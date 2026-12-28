package notify

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"maps"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type Service struct {
	Adapters   *adapters.Registry
	UpdateWork func() (func(), bool)
	Reports    ReportSource
	Overview   OverviewSource
	db         *store.DB
	clk        clock.Clock
	aud        *audit.Writer
	keys       *keystore.Keystore
	wire       transport
	publicURL  string
	linkHint   string
	kinds      []Kind
	// installation: this database is the platform of a tenant installation.
	installation bool
	// There is one scheduler per database. The token serializes concurrent tick
	// calls without making their cancellation wait on the network.
	tickToken  chan struct{}
	recoveryMu sync.Mutex
	recovered  bool
	finishedMu sync.Mutex
	finished   map[string]finishedAttempt
}

func New(db *store.DB, clk clock.Clock, aud *audit.Writer, keys *keystore.Keystore, guard *netguard.Guard, publicURL string) (*Service, error) {
	base, err := PublicURL(publicURL)
	if err != nil {
		return nil, err
	}
	return &Service{db: db, clk: clk, aud: aud, keys: keys, wire: transport{guard: guard, clk: clk}, publicURL: base, kinds: []Kind{
		smtpKind{}, webhookKind{}, teamsKind{}, slackKind{}, syslogKind{}, ntfyKind{}, gotifyKind{},
	}, tickToken: make(chan struct{}, 1)}, nil
}

// LimitToTenant hands the service the ranges of the tenant its cell serves.
// Call it during construction, before the service sends anything. Without it
// (the combined cell) a channel reaches every private network.
func (s *Service) LimitToTenant(scope *netguard.TenantScope) { s.wire.tenant = scope }

func (s *Service) Definitions() []Definition {
	out := make([]Definition, 0, len(s.kinds))
	for _, k := range s.kinds {
		out = append(out, k.Definition())
	}
	return out
}

func (s *Service) kind(id string) Kind {
	for _, k := range s.kinds {
		if k.Definition().ID == id {
			return k
		}
	}
	return nil
}

func jsonText(v any) (string, error) { b, e := json.Marshal(v); return string(b), e }
func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return store.ErrNotFound
	}
	return err
}
func conflict(err error) error {
	if store.IsUnique(err) {
		return store.ErrConflict
	}
	return err
}

type rowScanner interface{ Scan(...any) error }

func channelRow(row rowScanner) (Channel, error) {
	var c Channel
	var settings, secretIDs string
	if err := row.Scan(&c.ID, &c.Name, &c.Kind, &settings, &secretIDs); err != nil {
		return c, notFound(err)
	}
	if err := json.Unmarshal([]byte(settings), &c.Settings); err != nil {
		return c, err
	}
	c.SecretSet = map[string]bool{}
	var ids map[string]string
	if err := json.Unmarshal([]byte(secretIDs), &ids); err != nil {
		return c, err
	}
	for field := range ids {
		c.SecretSet[field] = true
	}
	c.SecretRevision = store.EditRevision(c.ID, ids)
	c.Revision = store.EditRevision(c.ID, c.Name, c.Kind, c.Settings, c.SecretRevision)
	return c, nil
}

const selectChannel = `SELECT c.id,c.name,c.kind,c.settings,
 (SELECT json_group_object(field,secret_id) FROM notification_secrets WHERE channel_id=c.id)
 FROM notification_channels c WHERE c.deleted=0`

func listRows[T any](rows *sql.Rows, scan func(rowScanner) (T, error)) ([]T, error) {
	defer rows.Close()
	out := []T{}
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Service) Channels(ctx context.Context) ([]Channel, error) {
	rows, err := s.db.SQL().QueryContext(ctx, selectChannel+` ORDER BY c.name,c.id`)
	if err != nil {
		return nil, err
	}
	return listRows(rows, channelRow)
}

func (s *Service) Channel(ctx context.Context, id string) (Channel, error) {
	return s.channel(ctx, s.db.SQL(), id)
}

func (s *Service) channel(ctx context.Context, q store.Querier, id string) (Channel, error) {
	return channelRow(q.QueryRowContext(ctx, selectChannel+` AND c.id=?`, id))
}

func unreadableSecret(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound) || errors.Is(err, vault.ErrOpen)
}

// Receiver is the server that a channel sends to. Host is empty if the stored
// URL cannot be read: such a channel sends nothing.
type Receiver struct{ Channel, Host string }

func (s *Service) Receivers(ctx context.Context) ([]Receiver, error) {
	channels, err := s.Channels(ctx)
	if err != nil {
		return nil, err
	}
	var out []Receiver
	for _, c := range channels {
		p, err := s.loadProfile(ctx, s.db.SQL(), c.ID, nil)
		if err != nil && !unreadableSecret(err) && !errors.Is(err, ErrInvalid) {
			return nil, err
		}
		host := setting[string](p, "host")
		if u, err := httpsURL(cmp.Or(p.secret("url"), setting[string](p, "url"))); err == nil && host == "" {
			host = u.Hostname()
		}
		out = append(out, Receiver{c.Name, host})
	}
	return out, nil
}

func (s *Service) loadProfile(ctx context.Context, q store.Querier, id string, replacements map[string]vault.Secret) (profile, error) {
	c, err := s.channel(ctx, q, id)
	p := profile{c, map[string]vault.Secret{}}
	if err != nil {
		return p, err
	}
	for field := range c.SecretSet {
		var secretID string
		if err := q.QueryRowContext(ctx, `SELECT secret_id FROM notification_secrets WHERE channel_id=? AND field=?`, id, field).Scan(&secretID); err != nil {
			return p, err
		}
		sec, err := s.keys.Get(ctx, q, secretID, id, "notification_"+field)
		if err != nil {
			if unreadableSecret(err) {
				if _, supplied := replacements[field]; supplied {
					continue
				}
				return p, invalid(field, "could not be read. Enter its replacement to save the channel")
			}
			return p, err
		}
		p.secrets[field] = sec
	}
	return p, nil
}

// SaveChannel creates (empty id) or replaces the public settings of a channel.
// Unspecified secrets are retained. An explicit empty value removes an optional secret.
func (s *Service) SaveChannel(ctx context.Context, actor, id string, in ChannelInput) (Channel, error) {
	var out Channel
	k := s.kind(in.Kind)
	if k == nil {
		return out, invalid("kind", "is not a registered notification channel")
	}
	if in.Settings == nil {
		in.Settings = map[string]json.RawMessage{}
	}
	err := s.db.Tx(ctx, func(tx *sql.Tx) error {
		create := id == ""
		var first bool
		var previous profile
		p := profile{Channel: Channel{ID: id, Name: in.Name, Kind: in.Kind, Settings: in.Settings}, secrets: maps.Clone(in.Secrets)}
		if create {
			p.ID = store.NewID("nch")
			if err := tx.QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM notification_channels)`).Scan(&first); err != nil {
				return err
			}
		} else {
			old, err := s.loadProfile(ctx, tx, id, in.Secrets)
			if err != nil {
				return err
			}
			if in.Revision != nil && *in.Revision != old.Revision {
				return store.ErrSettingsChanged
			}
			if old.Kind != in.Kind {
				return invalid("kind", "cannot be changed on an existing channel")
			}
			previous = old
			p.secrets = maps.Clone(old.secrets)
			maps.Copy(p.secrets, in.Secrets)
			if bound, ok := k.(interface {
				reboundSecret(old, next profile) string
			}); ok {
				if field := bound.reboundSecret(old, p); field != "" && old.secret(field) != "" {
					fresh, supplied := in.Secrets[field]
					if !supplied || len(fresh.Reveal()) == 0 {
						return invalid(field, "must be entered again when the channel's destination or identity changes; VERNIMP will not send the stored credential to a changed destination")
					}
				}
			}
		}
		if err := validateProfile(p, k); err != nil {
			return err
		}
		body, err := jsonText(p.Settings)
		if err != nil {
			return err
		}
		action := "notification.channel.updated"
		if create {
			action = "notification.channel.created"
			_, err = tx.ExecContext(ctx, `INSERT INTO notification_channels(id,name,kind,settings) VALUES(?,?,?,?)`, p.ID, p.Name, p.Kind, body)
		} else {
			_, err = tx.ExecContext(ctx, `UPDATE notification_channels SET name=?,settings=? WHERE id=?`, p.Name, body, p.ID)
		}
		if err != nil {
			return conflict(err)
		}
		for field, sec := range in.Secrets {
			if err := s.replaceSecret(ctx, tx, p.ID, field, sec); err != nil {
				return err
			}
		}
		if err := s.auditChannelSettings(ctx, tx, k, previous, p, actor, action); err != nil {
			return err
		}
		if s.installation {
			if create {
				if err := s.addToInstallation(ctx, tx, actor, p.ID); err != nil {
					return err
				}
			}
		} else if first {
			for _, r := range defaultRules(p.ID) {
				if _, err := s.saveRuleTx(ctx, tx, actor, "", r); err != nil {
					return err
				}
			}
		}
		out, err = s.channel(ctx, tx, p.ID)
		return err
	})
	return out, err
}

func (s *Service) auditChannelSettings(ctx context.Context, tx *sql.Tx, k Kind, old, next profile, actor, action string) error {
	detail := map[string]any{"kind": next.Kind}
	for _, field := range []string{"host", "port", "format", "transport", "plaintext_ack"} {
		if value, ok := next.Settings[field]; ok {
			detail[field] = value
		}
	}
	plaintext, previouslyPlaintext := false, false
	if mode, ok := k.(interface {
		auditTransport(profile) (transport, format string, plaintextAcknowledged bool)
	}); ok {
		detail["transport"], detail["format"], plaintext = mode.auditTransport(next)
		detail["plaintext_ack"] = plaintext
		_, _, previouslyPlaintext = mode.auditTransport(old)
	}
	event := audit.Event{Actor: actor, Action: action, ObjectType: "notification_channel", ObjectID: next.ID, Detail: detail}
	if err := s.aud.AppendTx(ctx, tx, event); err != nil {
		return err
	}
	if plaintext && !previouslyPlaintext {
		event.Action = "notification.channel.plaintext_acknowledged"
		return s.aud.AppendTx(ctx, tx, event)
	}
	return nil
}

func (s *Service) replaceSecret(ctx context.Context, tx *sql.Tx, id, field string, sec vault.Secret) error {
	var old string
	err := tx.QueryRowContext(ctx, `SELECT secret_id FROM notification_secrets WHERE channel_id=? AND field=?`, id, field).Scan(&old)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if old != "" {
		if _, err := tx.ExecContext(ctx, `DELETE FROM notification_secrets WHERE channel_id=? AND field=?`, id, field); err != nil {
			return err
		}
		if err := store.DeleteSecret(ctx, tx, old); err != nil {
			return err
		}
	}
	if sec.IsZero() {
		return nil
	}
	next, err := s.keys.Put(ctx, tx, id, "notification_"+field, sec)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO notification_secrets(channel_id,field,secret_id) VALUES(?,?,?)`, id, field, next)
	return err
}

func (s *Service) DeleteChannel(ctx context.Context, actor, id string) error {
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		c, err := s.channel(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.refuseChannelInUse(ctx, tx, id); err != nil {
			return err
		}
		for field := range c.SecretSet {
			if err := s.replaceSecret(ctx, tx, id, field, vault.Secret{}); err != nil {
				return err
			}
		}
		for _, query := range []string{
			`UPDATE notification_channels SET deleted=1,settings='{}' WHERE id=?`,
			`DELETE FROM notification_rule_channels WHERE channel_id=?`,
			`DELETE FROM notification_silence WHERE channel_id=?`,
		} {
			if _, err := tx.ExecContext(ctx, query, id); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET next_ms=NULL,updated_ms=? WHERE channel_id=? AND state='unknown'`, store.Ms(s.clk.Now()), id); err != nil {
			return err
		}
		// The messages of a group that was sent, or is being sent, take its
		// outcome. They were not cancelled.
		if err := s.settleGroups(ctx, tx); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE notification_outbox SET state='cancelled',next_ms=NULL,updated_ms=? WHERE channel_id=? AND state IN ('pending','retrying')
 AND id NOT IN (SELECT j.value FROM notification_outbox g,json_each(g.route_rule,'$.members') j WHERE g.channel_id=? AND g.state='sending' AND instr(g.event_id,?)=1)`, store.Ms(s.clk.Now()), id, id, groupPrefix); err != nil {
			return err
		}
		if err := s.aud.CloseAlert(ctx, tx, "notification_channel", id, ConditionFailed); err != nil {
			return err
		}
		return s.change(ctx, tx, actor, "notification.channel.deleted", "notification_channel", id)
	})
}

func (s *Service) change(ctx context.Context, tx *sql.Tx, actor, action, kind, id string) error {
	return s.aud.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: action, ObjectType: kind, ObjectID: id})
}

// Run is started and joined with the application's durable schedulers.
func (s *Service) Run(ctx context.Context, interval time.Duration, report func(error)) {
	for ctx.Err() == nil {
		if err := s.Tick(ctx); err != nil && ctx.Err() == nil {
			report(err)
		}
		if s.clk.Sleep(ctx, interval) != nil {
			return
		}
	}
}
