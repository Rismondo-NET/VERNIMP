package rehearsal

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// seed only ever receives new paths in Run's private directory. No daemon,
// adapter, account or scheduler is constructed. The synthetic grant has no
// executable action. Its only purpose is to prove that restore removes authority.
func seed(ctx context.Context, clk clock.Clock, dbPath, keyPath, instance string, token vault.Secret) (err error) {
	key := make([]byte, vault.KeySize)
	defer clear(key)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, key, 0o600); err != nil {
		return err
	}
	v, err := vault.New(1, key)
	if err != nil {
		return err
	}
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, db.Close()) }()
	now := clk.Now()
	q := db.SQL()
	if err := store.CreateInstance(ctx, q, instance, now); err != nil {
		return err
	}
	keys := keystore.Keystore{Vault: v, Clock: clk}
	if err := keys.CheckKEK(ctx, db); err != nil {
		return err
	}
	id, err := keys.Put(ctx, q, "profile", keystore.PurposeDeviceToken, token)
	if err != nil {
		return err
	}
	if err := store.CreateConnectionProfile(ctx, q, store.ConnectionProfile{
		ID: "profile", Name: "Synthetic profile", Adapter: "synthetic", Host: "replacement.invalid",
		Port: 443, AuthSecretID: id, Environment: "lab", Created: now,
	}); err != nil {
		return err
	}
	if err := store.CreateConsumer(ctx, q, store.Consumer{
		ID: "consumer", Name: "Synthetic consumer", Adapter: "synthetic", ConnectionProfileID: "profile",
		Environment: "lab", Created: now,
	}); err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO approvals(id,kind,state,action,created_by,created_ms,expires_ms)
		VALUES('grant','single_use','active','synthetic','rehearsal',?,?)`, store.Ms(now), store.Ms(now.Add(time.Hour))); err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, `INSERT INTO jobs(id,kind,idempotency_key,subject_type,subject_id,state,approval_id,next_run_ms,created_ms,updated_ms)
		VALUES('work','synthetic','once','consumer','consumer','queued','grant',?,?,?)`, store.Ms(now), store.Ms(now), store.Ms(now)); err != nil {
		return err
	}
	aud := audit.New(db, clk)
	if err := aud.Append(ctx, audit.Event{Actor: "rehearsal", Action: "rehearsal.seeded", ObjectType: "instance", ObjectID: instance}); err != nil {
		return err
	}
	head, err := aud.Head(ctx)
	if err != nil {
		return err
	}
	return os.WriteFile(dbPath+".audit-anchor", fmt.Appendf(nil, "%d %s %d\n", head.Seq, head.Hash, now.Unix()), 0o600)
}
