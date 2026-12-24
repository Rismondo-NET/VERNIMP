package notify

import (
	"context"
	"database/sql"
	"errors"
	"sync"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/processwork"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func unavailableChannelSecret(err error) bool {
	return errors.Is(err, sql.ErrNoRows) || errors.Is(err, store.ErrNotFound) || errors.Is(err, vault.ErrOpen)
}

// BackfillPrivateAddresses snapshots the configured receivers that predate
// the address policy. Only migration 0047 can mark a row for backfill.
func (s *Service) BackfillPrivateAddresses(ctx context.Context) error {
	if err := s.BeginPrivateAddressHolds(ctx); err != nil {
		return err
	}
	rows, err := s.db.SQL().QueryContext(ctx, selectChannel+` AND c.private_addresses_pending=1 AND c.private_addresses_unusable=0 ORDER BY c.id`)
	if err != nil {
		return err
	}
	channels, err := listRows(rows, channelRow)
	if err != nil || len(channels) == 0 {
		return err
	}
	const workers = 4
	jobs := make(chan int, len(channels))
	for i := range channels {
		jobs <- i
	}
	close(jobs)
	errs := make([]error, len(channels))
	var wg sync.WaitGroup
	for range min(workers, len(channels)) {
		wg.Go(func() {
			for i := range jobs {
				if ctx.Err() != nil {
					return
				}
				func() {
					defer processwork.Contain(ctx, &errs[i])
					errs[i] = s.backfillChannelAddresses(ctx, channels[i])
				}()
			}
		})
	}
	wg.Wait()
	return errors.Join(ctx.Err(), errors.Join(errs...))
}

func (s *Service) backfillChannelAddresses(ctx context.Context, c Channel) error {
	host, err := s.legacyHost(ctx, c)
	if err != nil {
		if !errors.Is(err, ErrInvalid) && !unavailableChannelSecret(err) {
			return err
		}
		_, err = s.db.SQL().ExecContext(ctx, `UPDATE notification_channels SET private_addresses_unusable=1
			WHERE id=? AND deleted=0 AND private_addresses_pending=1`, c.ID)
		return err
	}
	addresses, err := s.wire.guard.SnapshotPrivateAddresses(ctx, host)
	if err != nil && !errors.Is(err, netguard.ErrBlockedAddress) {
		return nil // a DNS failure says nothing about the destination's addresses
	}
	return s.recordAddresses(ctx, c.ID, addresses, err == nil)
}

func (s *Service) legacyHost(ctx context.Context, c Channel) (string, error) {
	p := profile{Channel: c}
	if host := setting[string](p, "host"); host != "" {
		if !validHost(host) {
			return "", ErrInvalid
		}
		return host, nil
	}
	raw := setting[string](p, "url")
	if c.SecretSet["url"] {
		var id string
		if err := s.db.SQL().QueryRowContext(ctx, `SELECT secret_id FROM notification_secrets
			WHERE channel_id=? AND field='url'`, c.ID).Scan(&id); err != nil {
			return "", err
		}
		secret, err := s.keys.Get(ctx, s.db.SQL(), id, c.ID, "notification_url")
		if err != nil {
			return "", err
		}
		defer secret.Zero()
		raw = string(secret.Reveal())
	}
	u, err := httpsURL(raw)
	if err != nil {
		return "", err
	}
	return u.Hostname(), nil
}

func (s *Service) recordAddresses(ctx context.Context, id string, addresses []string, resolved bool) error {
	addresses = append([]string{}, addresses...)
	encoded, err := jsonText(addresses)
	if err != nil {
		return err
	}
	return s.db.Tx(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE notification_channels
			SET settings=json_set(settings,'$.private_addresses',json(?)),private_addresses_pending=0
			WHERE id=? AND deleted=0 AND private_addresses_pending=1`, encoded, id)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if err := s.releaseAddressHold(ctx, tx, "system", id); err != nil {
			return err
		}
		return s.aud.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "notification.channel.private_addresses_migrated",
			ObjectType: "notification_channel", ObjectID: id, Detail: map[string]any{privateAddresses: addresses, "resolved": resolved}})
	})
}
