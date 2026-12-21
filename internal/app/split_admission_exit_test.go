package app

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// The parent gets the plan before confirmation. It never receives the
// password, session token, handoff reference or outcome from the writer.
type admissionExitPin struct {
	Path, Dir, KeyFile string
	Plan               splitrecovery.Plan
	NowMS              int64
}

func armAdmissionExit(t *testing.T, s splitPreviewSource, db *store.DB, dir, keyFile string, p splitrecovery.Plan, point string) {
	t.Helper()
	pin := admissionExitPin{s.path, dir, keyFile, p, s.keys.Clock.Now().UnixMilli()}
	splitCheck(t, json.NewEncoder(os.Stdout).Encode(pin))
	var ack bool
	if json.NewDecoder(os.Stdin).Decode(&ack) != nil || !ack {
		t.Fatal("missing admission supervisor")
	}
	published := func() bool {
		_, err := os.Stat(filepath.Join(dir, "migration.handoff"))
		return err == nil
	}
	if point == "admissionBefore" {
		// The final window check follows publication, inside the writer.
		s.keys.Clock = proofClock{s.keys.Clock, func() {
			if published() {
				os.Exit(91)
			}
		}}
	} else {
		db.AfterCommit(func(context.Context) {
			if published() {
				os.Exit(92)
			}
		})
	}
}

func TestSplitAdmissionProcessExit(t *testing.T) {
	const marker = "admission-writer"
	if n := len(os.Args); n >= 3 && os.Args[n-2] == "--" && os.Args[n-1] == marker {
		var point string
		splitCheck(t, json.NewDecoder(os.Stdin).Decode(&point))
		if point != "admissionBefore" && point != "admissionAfter" {
			t.Fatal("unexpected admission interruption")
		}
		raw := store.NewID("test")
		password := vault.SecretString(raw)
		defer password.Zero()
		prepareRegisterSite(t, raw).exercise(t, point, "", password)
		t.Fatal("admission returned to its caller")
	}
	t.Parallel()
	for point, code := range map[string]int{"admissionBefore": 91, "admissionAfter": 92} {
		t.Run(point, func(t *testing.T) {
			pin := runSplitChild(t, "TestSplitAdmissionProcessExit", marker, point, code,
				func(pin admissionExitPin) bool { return pin.Plan.AttemptID != "" })
			pin.check(t, point == "admissionAfter")
		})
	}
}

func (pin admissionExitPin) check(t *testing.T, committed bool) {
	t.Helper()
	ctx := t.Context()
	lock, err := instancelock.AcquireOffline(pin.Path+".lock", nil)
	splitCheck(t, err)
	defer func() { splitCheck(t, lock.Release()) }()
	key, err := vault.Load(pin.KeyFile, 1)
	splitCheck(t, err)
	defer key.Zero()
	p := pin.Plan
	ref, err := approval.ReadSplitHandoff(ctx, key, p.InstallationID, p.AttemptID, pin.Dir)
	splitCheck(t, err)
	digest, err := p.Digest()
	splitCheck(t, err)
	if ref.IntentRef != p.IntentRef || ref.Digest != digest {
		t.Fatal("missing or unrelated admission handoff")
	}
	reader, err := store.OpenReadOnly(ctx, pin.Path)
	splitCheck(t, err)
	defer func() { splitCheck(t, reader.Close()) }()
	s := splitPreviewSource{path: pin.Path, installation: p.InstallationID, version: p.ServerVersion,
		keys: &keystore.Keystore{Vault: key, Clock: clock.NewFake(time.UnixMilli(pin.NowMS))}}
	splitCheck(t, reader.Tx(ctx, func(tx *sql.Tx) error {
		order, readErr := s.readRegistered(ctx, tx, ref)
		head, err := splitSnapshotHead(ctx, tx)
		if err != nil || !s.anchorAt(ctx, tx, p.H0) {
			return errors.New("unverified admission history")
		}
		var sessions, approvals, attempts int
		if err := tx.QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions),
			(SELECT count(*) FROM approvals), (SELECT count(*) FROM split_attempts)`).Scan(&sessions, &approvals, &attempts); err != nil {
			return err
		}
		if committed {
			if readErr != nil || order.Spent.Plan != p || head != ref.ChainHead || sessions != 0 || approvals != 1 || attempts != 1 {
				return errors.New("lost response concealed an incomplete admission")
			}
		} else if readErr == nil || order != (approval.SplitOrder{}) || head != p.H0 || sessions != 1 || approvals != 0 || attempts != 0 {
			return errors.New("uncommitted handoff accepted or rollback incomplete")
		}
		return nil
	}))
}
