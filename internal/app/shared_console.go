package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// sharedConsole keeps the certificate of the console, which every tenant uses,
// out of the hands of the administrators of the tenant it belongs to. It exists
// only for the default tenant of an installation with tenants.
//
// The rule: whatever belongs to a certificate that is paired with the console
// is changed by a platform administrator only. It is asked for a request
// (request), for a job when it is stored, retried or cancelled and again before
// each of its steps (permit), and for every use of the key (hold).
//
// A pairing made by a platform administrator is recorded on the platform
// (store.ConsolePermit). That record, not the account, is the authority of the
// unattended renewals and deliveries that follow.
type sharedConsole struct {
	root, cell *App
	tenant     string
	unrecorded atomic.Bool // the platform's history may lack a selection
}

// upgradeActor names what existed when this version was installed.
const upgradeActor = "system:upgrade"

var errSharedConsole = cause.With(authz.ErrRole, cause.PlatformAdminNeeded, nil)

// objectIDs finds the identifiers of objects in any text (store.NewID).
var objectIDs = regexp.MustCompile(`\b[a-z][a-z0-9]{0,15}_[0-9a-f]{24}\b`)

func (a *App) shareConsole(b *App) *sharedConsole {
	s := &sharedConsole{root: a, cell: b, tenant: string(b.ID)}
	s.unrecorded.Store(true) // a stop in between: look once after each start
	b.Keys.Hold = s.hold
	b.Engine.Permit = s.permit
	b.Service.Paired = s.paired
	b.API.SharedUse, b.shared = s.request, s
	a.API.Installation.SharedNames = s
	return s
}

func (s *sharedConsole) platform() store.Querier { return s.root.Platform.DB.SQL() }

// person reports whether actor is an account and whether it administers the
// platform now. Everything else that acts is a part of the server.
func (s *sharedConsole) person(ctx context.Context, actor string) (person, admin bool, err error) {
	err = authn.PlatformAdmin(ctx, s.platform(), actor)
	switch {
	case err == nil:
		return true, true, nil
	case errors.Is(err, authz.ErrRole):
		return true, false, nil
	case errors.Is(err, store.ErrNotFound):
		return actor == "" || strings.HasPrefix(actor, "usr_"), false, nil
	}
	return true, false, err
}

// permits returns the bindings with a permit, and those of them that lead to
// the console.
func (s *sharedConsole) permits(ctx context.Context) (all map[string]bool, console []string, err error) {
	rows, err := store.ConsolePermits(ctx, s.platform(), s.tenant)
	all, console = map[string]bool{}, []string{}
	for _, p := range rows {
		all[p.BindingID] = true
		if p.ConsoleName != "" {
			console = append(console, p.BindingID)
		}
	}
	return all, console, err
}

// consoleAdapters are the target types that change what the console presents.
func (s *sharedConsole) consoleAdapters() []string {
	out := []string{}
	for _, m := range s.cell.Service.Adapters.Manifests() {
		if m.Capabilities.ChangesPlatform {
			out = append(out, m.Type)
		}
	}
	return out
}

// named lists the objects that a stored job, approval, request, delivery or
// reissue is about.
const namedObjects = `WITH ids(id) AS (SELECT value FROM json_each(?1))
	SELECT subject_id||' '||params FROM jobs WHERE id IN ids
	UNION ALL SELECT certificate_id||' '||objects||' '||binding_ids FROM approvals WHERE id IN ids
	UNION ALL SELECT input||' '||job_id||' '||coalesce(result_version_id,'') FROM certificate_requests WHERE id IN ids
	UNION ALL SELECT certificate_id||' '||consumer_id FROM deployments WHERE id IN ids
	UNION ALL SELECT certificate_id FROM manual_certificate_requests WHERE id IN ids
	UNION ALL SELECT certificate_id FROM ca_reissue_items WHERE reissue_id IN ids AND state IN ('waiting','ordered')`

// sharedObjects: a certificate belongs to the console while one of its bindings
// leads there with a permit, and as long as the console serves it. ?4 adds what
// its renewal depends on.
const sharedObjects = `WITH ids(id) AS (SELECT value FROM json_each(?1)),
	held(id) AS (SELECT certificate_id FROM bindings WHERE id IN (SELECT value FROM json_each(?2))
		UNION SELECT v.certificate_id FROM versions v JOIN console_selections s ON s.version_id=v.id),
	target(id) AS (SELECT id FROM connection_profiles WHERE adapter IN (SELECT value FROM json_each(?3)))
	SELECT EXISTS(SELECT 1 FROM ids WHERE id IN held OR id IN target)
	OR EXISTS(SELECT 1 FROM versions WHERE id IN ids AND certificate_id IN held)
	OR EXISTS(SELECT 1 FROM bindings WHERE id IN ids AND (certificate_id IN held OR connection_profile_id IN target))
	OR EXISTS(SELECT 1 FROM consumers WHERE id IN ids AND connection_profile_id IN target)
	OR ?4 AND EXISTS(SELECT 1 FROM certificates c WHERE c.id IN held AND (c.ca_profile_id IN ids
		OR EXISTS(SELECT 1 FROM json_each(c.dns_profile_ids) WHERE value IN ids)))`

// touches reports whether an identifier in texts belongs to the console.
func (s *sharedConsole) touches(ctx context.Context, q store.Querier, settings bool, texts ...string) (bool, error) {
	seen := map[string]bool{}
	collect := func(text string) (fresh []string) {
		for _, id := range objectIDs.FindAllString(text, -1) {
			if !seen[id] {
				seen[id] = true
				fresh = append(fresh, id)
			}
		}
		return fresh
	}
	ids := collect(strings.Join(texts, " "))
	if len(ids) == 0 {
		return false, nil
	}
	_, console, err := s.permits(ctx)
	if err != nil {
		return false, err
	}
	shared := func(ids []string, settings bool) (yes bool, err error) {
		err = q.QueryRowContext(ctx, sharedObjects, jsonList(ids), jsonList(console), jsonList(s.consoleAdapters()), settings).Scan(&yes)
		return yes, err
	}
	if yes, err := shared(ids, settings); yes || err != nil {
		return yes, err
	}
	// A job names a delivery, a request names a job: follow the references.
	for range 4 {
		rows, err := q.QueryContext(ctx, namedObjects, jsonList(ids))
		if err != nil {
			return false, err
		}
		ids = nil
		for rows.Next() {
			var text string
			if err := rows.Scan(&text); err != nil {
				_ = rows.Close()
				return false, err
			}
			ids = append(ids, collect(text)...)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return false, err
		}
		if len(ids) == 0 {
			return false, nil
		}
		if yes, err := shared(ids, false); yes || err != nil {
			return yes, err
		}
	}
	return false, nil
}

func jsonList(list []string) string {
	b, _ := json.Marshal(list) // strings only
	return string(b)
}

// request is asked before a person changes something. path and body are what
// the request names; what the renewal of the console's certificate depends on
// counts only when the request is about it, not when it merely chooses it. A
// target type that leads to the console counts by its name.
func (s *sharedConsole) request(ctx context.Context, person, path string, body []string) error {
	q := s.cell.DB.SQL()
	shared, err := s.touches(ctx, q, true, path)
	for _, adapter := range s.consoleAdapters() {
		shared = shared || slices.Contains(body, adapter)
	}
	if err == nil && !shared {
		shared, err = s.touches(ctx, q, false, body...)
	}
	if err != nil || !shared {
		return err
	}
	return s.admit(ctx, person)
}

func (s *sharedConsole) admit(ctx context.Context, actor string) error {
	if person, admin, err := s.person(ctx, actor); err != nil {
		return err
	} else if person && !admin {
		return errSharedConsole
	}
	return nil
}

// permit is the same question for work: named are the identifiers a job or a
// pairing is about, actor is who asked for it.
func (s *sharedConsole) permit(ctx context.Context, q store.Querier, actor string, named ...string) error {
	if shared, err := s.touches(ctx, q, false, named...); err != nil || !shared {
		return err
	}
	err := s.admit(ctx, actor)
	if errors.Is(err, errSharedConsole) {
		return &engine.Parked{Code: cause.PlatformAdminNeeded, Reason: "The console of all tenants uses this certificate. Whoever asked for this is not a platform administrator (any more). A platform administrator can start it again."}
	}
	return err
}

// hold decides over the key of a certificate version, see package keyuse.
func (s *sharedConsole) hold(ctx context.Context, q store.Querier, secret string) error {
	use := keyuse.Of(ctx)
	if use.Here {
		return nil
	}
	if held, err := s.held(ctx, q, secret); err != nil || !held {
		return err
	}
	if len(use.Bindings) > 0 {
		all, _, err := s.permits(ctx)
		if err != nil {
			return err
		}
		for _, id := range use.Bindings {
			if !all[id] {
				return keystore.ErrHeld
			}
		}
		return nil
	}
	if use.Person != "" && !use.Token {
		if _, admin, err := s.person(ctx, use.Person); err != nil || admin {
			return err
		}
	}
	return keystore.ErrHeld
}

// held reports whether a key belongs to a certificate of the console or served
// it and is still valid.
func (s *sharedConsole) held(ctx context.Context, q store.Querier, secret string) (bool, error) {
	var certificate, leaf string
	err := q.QueryRowContext(ctx, `SELECT certificate_id,leaf_pem FROM versions WHERE key_secret_id=? LIMIT 1`, secret).Scan(&certificate, &leaf)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil // an order that has no certificate yet
	}
	if err != nil {
		return false, err
	}
	certs, err := pki.ParseCertificatesPEM([]byte(leaf))
	if err != nil || len(certs) == 0 {
		return true, nil
	}
	if yes, err := store.ConsoleKeyHeld(ctx, s.platform(), s.tenant, pki.SPKIFingerprint(certs[0]), s.cell.Service.Clock.Now()); err != nil || yes {
		return yes, err
	}
	return s.touches(ctx, q, false, certificate)
}

// paired runs in the transaction that stores a new binding. A platform
// administrator gives the permit by pairing; nobody else can pair here. The
// other places that hold the certificate get one if the administrator has seen
// them: seen are their bindings.
func (s *sharedConsole) paired(ctx context.Context, tx *sql.Tx, actor string, b store.Binding, seen []string) error {
	if shared, err := s.touches(ctx, tx, false, b.CertificateID, b.ConsumerID); err != nil || !shared {
		return err
	}
	if _, admin, err := s.person(ctx, actor); err != nil {
		return err
	} else if !admin {
		return errSharedConsole
	}
	grants := []store.ConsolePermit{{BindingID: b.ID, CertificateID: b.CertificateID, GrantedBy: actor}}
	var err error
	if grants[0].ConsoleName, err = s.consoleName(ctx, tx, b); err != nil {
		return err
	}
	if grants[0].ConsoleName != "" {
		all, _, err := s.permits(ctx)
		if err != nil {
			return err
		}
		others, err := store.ListCertificateBindings(ctx, tx, b.CertificateID)
		if err != nil {
			return err
		}
		var unseen []string
		for _, o := range others {
			if o.ID == b.ID || all[o.ID] {
				continue
			}
			if !slices.Contains(seen, o.ID) {
				place, err := s.placeName(ctx, tx, o)
				if err != nil {
					return err
				}
				unseen = append(unseen, place)
			}
			grants = append(grants, store.ConsolePermit{BindingID: o.ID, CertificateID: o.CertificateID, GrantedBy: actor})
		}
		if len(unseen) > 0 {
			return fmt.Errorf("%w: this certificate is also delivered to %s. They would receive each new key of the console. Review them and pair again", lifecycle.ErrConflict, strings.Join(unseen, ", "))
		}
	}
	// The platform comes last in the order of write locks, so nobody who holds
	// it waits for this tenant.
	return s.root.Platform.DB.Tx(ctx, func(ptx *sql.Tx) error { return s.grant(ctx, ptx, grants) })
}

func (s *sharedConsole) placeName(ctx context.Context, q store.Querier, b store.Binding) (string, error) {
	c, err := store.GetConsumer(ctx, q, b.ConsumerID)
	return c.Name, err
}

// grant stores permits and writes each new one into the platform's history.
func (s *sharedConsole) grant(ctx context.Context, ptx *sql.Tx, permits []store.ConsolePermit) error {
	for _, p := range permits {
		p.TenantID, p.Granted = s.tenant, s.cell.Service.Clock.Now()
		added, err := store.PutConsolePermit(ctx, ptx, p)
		if err != nil {
			return err
		}
		if !added {
			continue
		}
		if err := s.root.Platform.Audit.AppendTx(ctx, ptx, audit.Event{Actor: p.GrantedBy, Action: "console_certificate.permitted", ObjectType: "binding", ObjectID: p.BindingID,
			Detail: map[string]any{"tenant": s.tenant, "certificate": p.CertificateID, "consoleName": p.ConsoleName}}); err != nil {
			return err
		}
	}
	return nil
}

// consoleName is the name of the console a binding serves, or nothing.
func (s *sharedConsole) consoleName(ctx context.Context, q store.Querier, b store.Binding) (string, error) {
	consumer, err := store.GetConsumer(ctx, q, b.ConsumerID)
	if err != nil {
		return "", err
	}
	adapter, err := s.cell.Service.Adapters.Get(consumer.Adapter)
	if err != nil || !adapter.Manifest().Capabilities.ChangesPlatform {
		return "", nil // a target type this version does not know delivers nothing
	}
	if console, ok := adapter.(adapters.ConsoleBinding); ok {
		// A place without a valid name delivers nothing and gets no permit.
		name, _ := console.ConsoleName(adapters.Binding{Kind: b.Kind, Params: b.Params})
		return name, nil
	}
	return "", nil
}

const consoleSelected = "console_certificate.selected"

// admitSelection is asked before the console gets a certificate for a name. The
// key is held from here on. An empty version is the internal CA.
func (s *sharedConsole) admitSelection(ctx context.Context, name string, v store.Version) error {
	if v.Fingerprint == "" {
		return nil
	}
	certs, err := pki.ParseCertificatesPEM([]byte(v.LeafPEM))
	if err != nil || len(certs) == 0 {
		return errKeyMismatch
	}
	key := store.ConsoleKey{TenantID: s.tenant, Fingerprint: v.Fingerprint, KeySHA256: pki.SPKIFingerprint(certs[0]), NotAfter: v.NotAfter, First: s.cell.Service.Clock.Now()}
	gone, err := s.gonePermits(ctx, s.cell.DB.SQL())
	if err != nil {
		return err
	}
	return s.root.Platform.DB.Tx(ctx, func(ptx *sql.Tx) error {
		rows, err := store.ConsolePermits(ctx, ptx, s.tenant)
		if err != nil {
			return err
		}
		allowed := slices.ContainsFunc(rows, func(p store.ConsolePermit) bool {
			return p.ConsoleName == name && p.CertificateID == v.CertificateID && !slices.Contains(gone, p.BindingID)
		})
		if !allowed {
			// A rollback returns to what a platform administrator had
			// allowed before the pairing changed.
			if allowed, err = store.ConsoleServed(ctx, ptx, s.tenant, v.Fingerprint); err != nil {
				return err
			}
		}
		if !allowed {
			return errSharedConsole
		}
		return store.PutConsoleKey(ctx, ptx, key)
	})
}

// follow brings the platform's records up to what happened in the tenant.
func (s *sharedConsole) follow(ctx context.Context) {
	if err := s.endGonePermits(ctx); err != nil {
		s.root.Log.Warn("the permits of removed console pairings have not ended yet", "error", err)
	}
	s.recordSelections(ctx)
}

// recordSelections brings the platform's history up to what the tenant's says
// the console was given. It runs after each selection, and again in the next
// pass when that did not work: only what happened is written, each once.
func (s *sharedConsole) recordSelections(ctx context.Context) {
	if !s.unrecorded.Swap(false) {
		return
	}
	if err := s.copySelections(context.WithoutCancel(ctx)); err != nil {
		s.unrecorded.Store(true)
		s.root.Log.Warn("the platform's history does not show the latest certificate of the console yet", "error", err)
	}
}

func (s *sharedConsole) copySelections(ctx context.Context) error {
	const selections = `SELECT object_id,detail FROM audit_log WHERE action='` + consoleSelected + `' AND json_extract(detail,'$.correlationId') IS NOT NULL ORDER BY seq`
	type selection struct {
		name   string
		detail map[string]any
	}
	read := func(q store.Querier) (out []selection, err error) {
		rows, err := q.QueryContext(ctx, selections)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		for rows.Next() {
			var row selection
			var detail []byte
			if err := errors.Join(rows.Scan(&row.name, &detail), json.Unmarshal(detail, &row.detail)); err != nil {
				return nil, err
			}
			out = append(out, row)
		}
		return out, rows.Err()
	}
	made, err := read(s.cell.DB.SQL())
	if err != nil || len(made) == 0 {
		return err
	}
	permits, err := store.ConsolePermits(ctx, s.platform(), s.tenant)
	if err != nil {
		return err
	}
	return s.root.Platform.DB.Tx(ctx, func(ptx *sql.Tx) error {
		known, err := read(ptx)
		if err != nil {
			return err
		}
		for _, m := range made {
			if slices.ContainsFunc(known, func(k selection) bool { return k.detail["correlationId"] == m.detail["correlationId"] }) {
				continue
			}
			actor, _ := m.detail["requestedBy"].(string)
			if actor == "" {
				actor = "system"
			}
			delete(m.detail, "requestedBy")
			m.detail["tenant"] = s.tenant
			fingerprint, _ := m.detail["fingerprint"].(string)
			if v, err := store.VersionByFingerprint(ctx, s.cell.DB.SQL(), fingerprint); err == nil {
				for _, p := range permits {
					if p.ConsoleName == m.name && p.CertificateID == v.CertificateID {
						m.detail["permittedBy"], m.detail["certificate"] = p.GrantedBy, v.CertificateID
					}
				}
			}
			if err := s.root.Platform.Audit.AppendTx(ctx, ptx, audit.Event{Actor: actor, Action: consoleSelected, ObjectType: "console_name", ObjectID: m.name, Detail: m.detail}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ConditionConsolePlaces is the notice about places that already received the
// keys of the console before the platform kept permits.
const ConditionConsolePlaces = "console_certificate_places"

// checkPlaces keeps that notice until a platform administrator has decided
// about each place. names are the existing places by their binding: whoever
// holds the writer of the platform reads no tenant.
func (s *sharedConsole) checkPlaces(ctx context.Context, ptx *sql.Tx, names map[string]string) error {
	rows, err := store.ConsolePermits(ctx, ptx, s.tenant)
	if err != nil {
		return err
	}
	var places []string
	paired := map[string]bool{} // the page shows the places of these
	for _, p := range rows {
		_, exists := names[p.BindingID]
		paired[p.CertificateID] = paired[p.CertificateID] || exists && p.ConsoleName != ""
	}
	for _, p := range rows {
		if name, exists := names[p.BindingID]; exists && paired[p.CertificateID] && p.ConsoleName == "" && p.GrantedBy == upgradeActor {
			places = append(places, name)
		}
	}
	audit := s.root.Platform.Audit
	if len(places) == 0 {
		return audit.CloseAlert(ctx, ptx, "system", "console_places", ConditionConsolePlaces)
	}
	return audit.RaiseAlert(ctx, ptx, "system", "console_places", ConditionConsolePlaces,
		"The certificate of the console is also delivered to: "+strings.Join(places, ", ")+". They were set up before the update and still receive each new key. Keep or remove the permit of each place.")
}

// placeNames are the systems of all bindings of the tenant.
func (s *sharedConsole) placeNames(ctx context.Context) (map[string]string, error) {
	q := s.cell.DB.SQL()
	bindings, err := store.ListAllBindings(ctx, q)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, b := range bindings {
		if out[b.ID], err = s.placeName(ctx, q, b); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// DecidePlace implements httpapi.SharedNames.
func (s *sharedConsole) DecidePlace(ctx context.Context, actor, binding string, keep bool) error {
	names, err := s.placeNames(ctx)
	if err != nil {
		return err
	}
	return s.root.Platform.DB.Tx(ctx, func(ptx *sql.Tx) error {
		rows, err := store.ConsolePermits(ctx, ptx, s.tenant)
		if err != nil {
			return err
		}
		i := slices.IndexFunc(rows, func(p store.ConsolePermit) bool { return p.BindingID == binding && p.ConsoleName == "" })
		if i < 0 {
			return store.ErrNotFound
		}
		if err := s.endPermit(ctx, ptx, rows[i], actor); err != nil {
			return err
		}
		if keep {
			rows[i].GrantedBy = actor
			if err := s.grant(ctx, ptx, rows[i:i+1]); err != nil {
				return err
			}
		}
		return s.checkPlaces(ctx, ptx, names)
	})
}

func (s *sharedConsole) endPermit(ctx context.Context, ptx *sql.Tx, p store.ConsolePermit, actor string) error {
	if err := store.DeleteConsolePermit(ctx, ptx, s.tenant, p.BindingID); err != nil {
		return err
	}
	return s.root.Platform.Audit.AppendTx(ctx, ptx, audit.Event{Actor: actor, Action: "console_certificate.permit_ended", ObjectType: "binding", ObjectID: p.BindingID,
		Detail: map[string]any{"tenant": s.tenant, "certificate": p.CertificateID, "consoleName": p.ConsoleName, "permittedBy": p.GrantedBy}})
}

// pairingTime is how long a permit may be there before its binding: the
// platform commits first when somebody pairs.
const pairingTime = 5 * time.Minute

// endGonePermits ends the permits whose binding was removed.
func (s *sharedConsole) endGonePermits(ctx context.Context) error {
	gone, err := s.gonePermits(ctx, s.cell.DB.SQL())
	if err != nil || len(gone) == 0 {
		return err
	}
	names, err := s.placeNames(ctx)
	if err != nil {
		return err
	}
	return s.root.Platform.DB.Tx(ctx, func(ptx *sql.Tx) error {
		rows, err := store.ConsolePermits(ctx, ptx, s.tenant)
		if err != nil {
			return err
		}
		for _, p := range rows {
			if slices.Contains(gone, p.BindingID) && s.cell.Service.Clock.Now().Sub(p.Granted) >= pairingTime {
				if err := s.endPermit(ctx, ptx, p, "system"); err != nil {
					return err
				}
			}
		}
		return s.checkPlaces(ctx, ptx, names)
	})
}

// Console implements httpapi.SharedNames.
func (s *sharedConsole) Console(ctx context.Context) ([]httpapi.ConsoleName, *deploy.ConsoleTLSEndpoint) {
	return s.root.ConsoleNames(ctx), s.cell.Deployer.ConsoleTLSEndpoint()
}

// ConsoleCertificates implements httpapi.SharedNames: the certificates that a
// platform administrator put on the console, as far as their pairing still
// exists, each with the other places that receive its keys.
func (s *sharedConsole) ConsoleCertificates(ctx context.Context) ([]httpapi.ConsoleCertificate, error) {
	rows, err := store.ConsolePermits(ctx, s.platform(), s.tenant)
	if err != nil {
		return nil, err
	}
	out, places := []httpapi.ConsoleCertificate{}, map[string][]httpapi.ConsolePlace{}
	names, err := s.placeNames(ctx)
	if err != nil {
		return nil, err
	}
	for _, p := range rows { // those of the console come last
		name, exists := names[p.BindingID]
		if !exists {
			continue
		}
		if p.ConsoleName == "" {
			places[p.CertificateID] = append(places[p.CertificateID], httpapi.ConsolePlace{Binding: p.BindingID, Name: name, TakenOver: p.GrantedBy == upgradeActor})
			continue
		}
		c, err := store.GetCertificate(ctx, s.cell.DB.SQL(), p.CertificateID)
		if err != nil {
			return nil, err
		}
		out = append(out, httpapi.ConsoleCertificate{Name: p.ConsoleName, Certificate: c.Name, By: p.GrantedBy, At: p.Granted,
			Places: append([]httpapi.ConsolePlace{}, places[p.CertificateID]...)})
	}
	return out, nil
}

// ListenerNames and DecideName implement httpapi.SharedNames.
func (s *sharedConsole) ListenerNames(ctx context.Context) ([]httpapi.ListenerName, error) {
	return s.root.listenerNames(ctx)
}

func (s *sharedConsole) DecideName(ctx context.Context, actor string, d httpapi.NameDecision) error {
	return s.root.decideListenerName(ctx, actor, d)
}

// gonePermits are the bindings with a permit that do not exist, any more
// or not yet.
func (s *sharedConsole) gonePermits(ctx context.Context, q store.Querier) ([]string, error) {
	rows, err := store.ConsolePermits(ctx, s.platform(), s.tenant)
	if err != nil {
		return nil, err
	}
	var gone []string
	for _, p := range rows {
		if _, err := store.GetBinding(ctx, q, p.BindingID); errors.Is(err, store.ErrNotFound) {
			gone = append(gone, p.BindingID)
		} else if err != nil {
			return nil, err
		}
	}
	return gone, nil
}

// adopt takes over, once, what existed before the platform kept these records:
// a console certificate that was set up keeps being renewed and delivered.
func (s *sharedConsole) adopt(ctx context.Context) error {
	if done, err := store.SharedConsoleAdopted(ctx, s.platform()); err != nil || done {
		return err
	}
	q := s.cell.DB.SQL()
	bindings, err := store.ListAllBindings(ctx, q)
	if err != nil {
		return err
	}
	// What the console presents or is paired with, and every other place of the
	// same certificates: a renewal must not stop there.
	var permits []store.ConsolePermit
	shared := map[string]bool{}
	for _, b := range bindings {
		name, err := s.consoleName(ctx, q, b)
		if err != nil {
			return err
		}
		permits = append(permits, store.ConsolePermit{BindingID: b.ID, CertificateID: b.CertificateID, ConsoleName: name, GrantedBy: upgradeActor})
		if shared[b.CertificateID] = shared[b.CertificateID] || name != ""; !shared[b.CertificateID] {
			if shared[b.CertificateID], err = s.touches(ctx, q, false, b.CertificateID); err != nil {
				return err
			}
		}
	}
	permits = slices.DeleteFunc(permits, func(p store.ConsolePermit) bool { return !shared[p.CertificateID] })
	places, err := s.placeNames(ctx)
	if err != nil {
		return err
	}
	keys, err := s.servedKeys(ctx, q)
	if err != nil {
		return err
	}
	names, err := s.validatedNames(ctx, q)
	if err != nil {
		return err
	}
	now := s.cell.Service.Clock.Now()
	return s.root.Platform.DB.Tx(ctx, func(ptx *sql.Tx) error {
		if err := s.grant(ctx, ptx, permits); err != nil {
			return err
		}
		for _, k := range keys {
			if err := store.PutConsoleKey(ctx, ptx, k); err != nil {
				return err
			}
		}
		for _, name := range names {
			n := store.ListenerName{TenantID: s.tenant, Name: name, State: store.ListenerNameAllowed, Claims: s.root.claims(nil, s.tenant, name, false), DecidedBy: upgradeActor}
			if err := s.root.putName(ctx, ptx, n); err != nil {
				return err
			}
		}
		if err := s.checkPlaces(ctx, ptx, places); err != nil {
			return err
		}
		return store.SetSharedConsoleAdopted(ctx, ptx, now)
	})
}

// servedKeys are the still valid keys that the tenant's history says the
// console was served with.
func (s *sharedConsole) servedKeys(ctx context.Context, q store.Querier) ([]store.ConsoleKey, error) {
	now := s.cell.Service.Clock.Now()
	rows, err := q.QueryContext(ctx, `SELECT DISTINCT v.fingerprint,v.leaf_pem,v.not_after_ms FROM versions v WHERE v.not_after_ms>?1 AND (
		v.fingerprint IN (SELECT fingerprint FROM console_selections)
		OR v.fingerprint IN (SELECT json_extract(detail,'$.fingerprint') FROM audit_log WHERE action='console_certificate.selected' AND json_valid(detail)))`, store.Ms(now))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []store.ConsoleKey
	for rows.Next() {
		var fingerprint, leaf string
		var end int64
		if err := rows.Scan(&fingerprint, &leaf, &end); err != nil {
			return nil, err
		}
		certs, err := pki.ParseCertificatesPEM([]byte(leaf))
		if err != nil || len(certs) == 0 {
			continue // this version was never served
		}
		out = append(out, store.ConsoleKey{TenantID: s.tenant, Fingerprint: fingerprint, KeySHA256: pki.SPKIFingerprint(certs[0]), NotAfter: store.T(end), First: now})
	}
	return out, rows.Err()
}
