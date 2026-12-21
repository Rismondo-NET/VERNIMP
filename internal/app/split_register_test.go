package app

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/backup"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/instancelock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/splitrecovery"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const splitLoginSource = "192.0.2.40"

func TestSplitLocalConfirmation(t *testing.T) {
	t.Parallel()
	raw := store.NewID("test")
	password := vault.SecretString(raw)
	defer password.Zero()
	seed := prepareRegisterSite(t, raw)
	for _, scenario := range []string{"sessionRollback", "priorLogin", "staleAnchor", "tornAnchor", "blockedHandoff", "expiredAfterHandoff", "ordinaryStart"} {
		t.Run(scenario, func(t *testing.T) {
			seed.exercise(t, scenario, "", password)
		})
	}
}

func checkSplitRegistrationRollback(t *testing.T, source splitPreviewSource, auth *authn.Service, issuer *approval.Service, p splitrecovery.Plan, proof vault.Secret, session authn.Session, password vault.Secret) {
	t.Helper()
	ctx, writer := t.Context(), issuer.DB
	var inject string
	var observed, changed bool
	issuer.Audit.Observe(func(ctx context.Context, tx *sql.Tx, event audit.Event, at time.Time) error {
		if event.Action != "migration.authorized" {
			return nil
		}
		observed = true
		var err error
		switch inject {
		case "revoke":
			err = store.DeleteUserSessions(ctx, tx, p.AdminID)
		case "second":
			err = store.CreateSession(ctx, tx, store.Session{IDHash: store.NewID("session"), UserID: p.AdminID,
				CSRFHash: store.NewID("csrf"), Created: at, LastSeen: at, Expires: at.Add(time.Hour)})
		case "inventory":
			// A valid session and audit head cannot prove that the rest
			// of the installation still matches the migration profile.
			return tx.QueryRowContext(ctx, "DELETE FROM main.setup_guide WHERE id=1 RETURNING id=1").Scan(&changed)
		default:
			return nil
		}
		if err != nil {
			return err
		}
		var count int
		if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM main.sessions").Scan(&count); err != nil {
			return err
		}
		changed = inject == "revoke" && count == 0 || inject == "second" && count == 2
		return nil
	})
	wrong := vault.SecretString(store.NewID("test"))
	defer wrong.Zero()
	for _, trial := range []struct {
		ctx           context.Context
		token, source string
	}{
		{ctx, store.NewID("invalid"), splitLoginSource},
		{ctx, session.Token, "unverified"},
		{authz.WithReadScope(ctx, authz.Scope{Global: authz.Scoped}), session.Token, splitLoginSource},
		{audit.WithActingTeam(ctx, store.NewID("team")), session.Token, splitLoginSource},
	} {
		got, err := source.registerLocal(trial.ctx, auth, issuer, p, proof, trial.token, trial.source, password, t.TempDir())
		if !errors.Is(err, tenancy.ErrUnavailable) || got != (approval.SplitOrderRef{}) {
			t.Fatal("accepted an invalid source, session or delegated request")
		}
	}
	for _, mode := range []string{"revoke", "second", "inventory", "wrongPassword"} {
		inject, observed, changed = mode, false, false
		secret := password
		if mode == "wrongPassword" {
			secret = wrong
		}
		got, err := source.registerLocal(ctx, auth, issuer, p, proof, session.Token, splitLoginSource, secret, t.TempDir())
		if !errors.Is(err, tenancy.ErrUnavailable) || got != (approval.SplitOrderRef{}) || observed != (mode != "wrongPassword") || changed != observed {
			t.Fatalf("unexpected confirmation outcome for %s", mode)
		}
		var clean bool
		splitCheck(t, writer.SQL().QueryRowContext(ctx, `SELECT (SELECT count(*) FROM sessions)=1
			AND EXISTS(SELECT 1 FROM setup_guide WHERE id=1)
			AND NOT EXISTS(SELECT 1 FROM split_attempts) AND NOT EXISTS(SELECT 1 FROM approvals)
			AND NOT EXISTS(SELECT 1 FROM audit_log WHERE action IN ('migration.authorized','approval.created','approval.used'))`).Scan(&clean))
		if !clean || auth.CheckAccountSession(ctx, writer.SQL(), session.User, session.Token) != nil {
			t.Fatalf("incomplete confirmation rollback for %s", mode)
		}
		if mode == "wrongPassword" {
			head, err := issuer.Audit.Head(ctx)
			splitCheck(t, err)
			if head.Seq != p.H0.Seq+1 {
				t.Fatal("authentication denial not retained")
			}
			reader, err := store.OpenReadOnly(ctx, source.path)
			splitCheck(t, err)
			err = reader.Tx(ctx, func(tx *sql.Tx) error {
				_, token, err := source.previewLocal(ctx, tx, p.AdminID, "Default", source.keys.Clock.Now().Add(time.Minute))
				defer token.Zero()
				return err
			})
			splitCheck(t, reader.Close())
			if !errors.Is(err, errLocalHistory) {
				t.Fatal("new interactive preview after password denial")
			}
		}
	}
}

func TestSplitRegisterReopen(t *testing.T) {
	t.Parallel()
	seed := prepareRegisterSite(t, store.NewID("test"))
	for _, scenario := range []string{"damagedPhase", "prepare", "commitCell", "intentCollision", "expired", "missingHandoff", "interruptedBeforeBackup", "ordinaryStart"} {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()
			seed.test(t, scenario, "")
		})
	}
}

type registerSite struct {
	initializedSiteSeed
	installation, adminID string
	usedLocal             bool
	anchors               authz.IssuingCAAnchors
}

func prepareRegisterSite(t *testing.T, password string) registerSite {
	ctx := t.Context()
	s := newSeededSite(t)
	token := tokenLine.FindStringSubmatch(s.mustInit())[1]
	a := s.open()
	admin, err := a.Auth.Bootstrap(ctx, vault.SecretString(token), "admin", vault.SecretString(password))
	splitCheck(t, err)
	id, _, err := store.GetInstance(ctx, a.DB.SQL())
	splitCheck(t, err)
	splitCheck(t, a.Close())
	return registerSite{initializedSiteSeed: s.closedSeed(), installation: id, adminID: admin.ID}
}

func (seed registerSite) test(t *testing.T, scenario, terminal string) {
	seed.exercise(t, scenario, terminal, vault.Secret{})
}

func testSplitCoordination(t *testing.T, parent splitPreparedObservation, anchor *splitAnchorPin, in splitExitInput, attempt splitBackupAttempt, reservation, keyFile, terminal string) {
	t.Helper()
	ctx := t.Context()
	path, dir, id := attempt.path, attempt.dir, attempt.ref.InstallationID
	var pin splitrecovery.FlipRef
	var late splitProposal
	run := func(scope context.Context, work splitFlipWork, propose splitProposal) (*splitReceipt, error) {
		if _, ok := scope.Deadline(); !ok || scope.Err() != nil || work != in.Work || late != nil {
			t.Fatal("incorrect or repeated dispatch")
		}
		late = propose
		var receipt *splitReceipt
		var runErr error
		if terminal == "keyLostDuringRetention" {
			pin = runSplitWriter(t, in, func(ref splitrecovery.FlipRef) error {
				got, err := propose(ref)
				if err == nil {
					receipt = got
				}
				return err
			})
		} else {
			if terminal == "lostExit" {
				in.Scenario = terminal
			}
			receipt, runErr = launchTestFlip(t, scope, in, work, func(ref splitrecovery.FlipRef) (*splitReceipt, error) {
				pin = ref
				return propose(ref)
			})
		}
		if held := parent.guard.retained.Load(); held == nil || held.Ref != pin {
			t.Fatal("supervisor lost the proposal")
		}
		if parent.superviseMigration(scope, anchor, nil, nil) != errFlipUnknown || parent.guard.retained.Load() == nil {
			t.Fatal("reentered while awaiting exit")
		}
		attempt.keys.Clock.(*clock.Fake).Advance(24 * time.Hour)
		return receipt, runErr
	}
	pub := splitPublishedTest{dir: reservation, crash: splitCrashPoint{terminal, keyFile}}
	duplicate := parent
	retained := false
	paths := splitRestartPaths{path, dir, filepath.Dir(reservation), keyFile, id}
	ack := func(first splitStartExpectation) error {
		if retained {
			t.Fatal("duplicate supervisor request")
		}
		retained = true
		for _, db := range []string{path, parent.guard.stage.path, filepath.Join(filepath.Dir(path), "platform.db")} {
			if other, err := instancelock.AcquireOffline(db+".lock", nil); err == nil {
				_ = other.Release()
				t.Fatal("completion released a lock before acknowledgement")
			}
		}
		if terminal == "keyLostDuringRetention" {
			slot := t.TempDir()
			splitCheck(t, os.Chmod(slot, 0700))
			splitCheck(t, newRuntimeStore(t, paths).retainFirstStart(ctx, slot, first))
			key := filepath.Join(dir, "cell.key")
			splitCheck(t, os.Rename(key, key+".held"))
			return nil
		}
		return pub.retainStart(attempt, id, first)
	}
	err := parent.superviseMigration(ctx, anchor, run, ack)
	if late == nil || duplicate.superviseMigration(ctx, anchor, run, ack) != errFlipUnknown {
		t.Fatal("reused a completed exchange")
	}
	if receipt, err := late(pin); receipt != nil || err == nil {
		t.Fatal("late proposal received an acknowledgement")
	}
	if terminal == "lostExit" {
		if err != errFlipUnknown || retained || parent.guard.retained.Load() != nil || !splitCanonicalVacant(filepath.Dir(path)) {
			t.Fatal("uncertain writer exit authorized completion")
		}
		w, err := splitrecovery.ReadFlipWitness(ctx, dir, attempt.keys.Vault, pin)
		splitCheck(t, err)
		if readSplitReservation(t, attempt, reservation, w) != splitrecovery.FlipReserved ||
			splitrecovery.CheckFlipConfirmation(ctx, reservation, attempt.keys.Vault, w) == nil ||
			splitrecovery.CheckCompactReservation(ctx, reservation, attempt.keys.Vault, w) == nil {
			t.Fatal("unexpected progress after lost exit")
		}
		lock, err := instancelock.AcquireOffline(path+".lock", nil)
		splitCheck(t, err)
		defer func() { splitCheck(t, lock.Release()) }()
		testCommittedCell(t, attempt, pin, "", parent, anchor, splitCrashPoint{})
		return
	}
	if terminal == "keyLostDuringRetention" {
		if err != errFlipUnknown || !retained {
			t.Fatal("completion missed loss of the redundant key during retention")
		}
		locks, err := paths.lockPair()
		splitCheck(t, err)
		splitCheck(t, locks.Release())
		if inspectCompletedRestart(ctx, paths, attempt.keys.Clock) != splitrecovery.Blocked {
			t.Fatal("admitted a restart without the redundant key")
		}
		key := filepath.Join(dir, "cell.key")
		splitCheck(t, os.Rename(key+".held", key))
		if duplicate.superviseMigration(ctx, anchor, run, ack) != errFlipUnknown {
			t.Fatal("retried after key restoration")
		}
		reader, err := store.OpenReadOnly(ctx, path)
		splitCheck(t, err)
		err = reader.Tx(ctx, func(tx *sql.Tx) error {
			h, err := splitSnapshotHead(ctx, tx)
			if err != nil || h.Seq != anchor.seq || h.Hash != anchor.hash || h.Seq != pin.Prepared.CombinedHead.Seq+1 {
				return errors.New("cell completed without the redundant key")
			}
			return audit.CheckSnapshot(ctx, tx, h.Seq, h.Hash)
		})
		splitCheck(t, errors.Join(err, reader.Close()))
		return
	}
	splitCheck(t, err)
	if !retained || parent.guard.retained.Load() != nil {
		t.Fatal("completion did not consume the proposal")
	}
	os.Exit(87)
}

func (seed registerSite) exercise(t *testing.T, scenario, terminal string, password vault.Secret) {
	ctx := t.Context()
	s := seed.copySite(t)
	var session authn.Session
	if password.Len() != 0 {
		a := s.open()
		var err error
		session, err = a.Auth.Login(ctx, "admin", password, splitLoginSource)
		splitCheck(t, err)
		if scenario == "priorLogin" {
			splitCheck(t, a.Auth.Logout(ctx, session.Token, session.User.ID))
			session, err = a.Auth.Login(ctx, "admin", password, splitLoginSource)
			splitCheck(t, err)
		}
		splitCheck(t, a.Close())
	}
	id := seed.installation
	path, dir := s.cfg.Database, filepath.Join(t.TempDir(), "attempt")
	splitCheck(t, os.Mkdir(dir, 0700))
	splitCheck(t, os.Mkdir(filepath.Join(dir, "backup"), 0700))
	lock, err := instancelock.AcquireOffline(path+".lock", nil)
	splitCheck(t, err)
	defer func() {
		if lock != nil {
			splitCheck(t, lock.Release())
		}
	}()
	crash := scenario == "exitBefore" || scenario == "exitAfter"
	load := func() splitPreviewSource {
		ring, err := vault.Load(s.cfg.KEKFile, 1)
		splitCheck(t, err)
		return splitPreviewSource{path: path, installation: id, version: "0.1.37", keys: &keystore.Keystore{Vault: ring, Clock: s.clk}, usedLocal: seed.usedLocal, anchors: seed.anchors}
	}
	source := load()
	defer source.keys.Vault.Zero()
	reader, err := store.OpenReadOnly(ctx, path)
	splitCheck(t, err)
	var anchor splitAnchorPin
	var p splitrecovery.Plan
	var proof vault.Secret
	splitCheck(t, reader.Tx(ctx, func(tx *sql.Tx) error {
		var e error
		deadline := s.clk.Now().Add(time.Minute)
		if password.Len() != 0 {
			p, proof, e = source.previewLocal(ctx, tx, seed.adminID, "Default", deadline)
			if scenario == "priorLogin" {
				if !errors.Is(e, errLocalHistory) || proof.Len() != 0 {
					return errors.New("interactive preview accepted prior login")
				}
				// Even a general projection proof must not bypass the writer.
				p, proof, e = source.preview(ctx, tx, seed.adminID, "Default", deadline)
			}
		} else {
			p, proof, e = source.preview(ctx, tx, seed.adminID, "Default", deadline)
		}
		if e == nil && (crash || scenario == "prepare") {
			anchor, e = pinSplitAnchor(ctx, tx, path)
			if e == nil && (anchor.seq != p.H0.Seq || anchor.hash != p.H0.Hash) {
				return errors.New("preview anchor mismatch")
			}
		}
		return e
	}))
	defer proof.Zero()
	if password.Len() != 0 {
		splitCheck(t, reader.Tx(ctx, func(tx *sql.Tx) error {
			return source.check(ctx, tx, p, seed.adminID, proof)
		}))
	}
	splitCheck(t, reader.Close())
	writer, err := store.OpenExisting(ctx, path)
	splitCheck(t, err)
	issuer := &approval.Service{DB: writer, Clock: s.clk, Audit: audit.New(writer, s.clk)}
	var ref approval.SplitOrderRef
	if password.Len() != 0 {
		// The coordinator always uses a real session. Exercise rollback
		// separately without fabricating a confirmation for this path.
		s.clk.Advance(time.Second)
		auth := authn.New(writer, s.clk, issuer.Audit)
		if scenario == "previewTeamDrift" || scenario == "previewManualDrift" {
			query := "UPDATE main.teams SET name='Changed after preview'"
			if scenario == "previewManualDrift" {
				query = "UPDATE main.certificates SET name='Changed after preview'"
			}
			changed, err := writer.SQL().ExecContext(ctx, query)
			splitCheck(t, err)
			if n, err := changed.RowsAffected(); err != nil || n != 1 {
				t.Fatal("preview drift was not applied")
			}
			db, err := store.OpenReadOnly(ctx, path)
			splitCheck(t, err)
			err = db.Tx(ctx, func(tx *sql.Tx) error { return source.check(ctx, tx, p, seed.adminID, proof) })
			splitCheck(t, db.Close())
			if !errors.Is(err, tenancy.ErrUnavailable) {
				splitCheck(t, writer.Close())
				t.Fatal("fresh preview accepted inventory drift")
			}
		}
		if scenario == "admissionBefore" || scenario == "admissionAfter" {
			armAdmissionExit(t, source, writer, dir, s.cfg.KEKFile, p, scenario)
		}
		if scenario == "sessionRollback" {
			defer func() { splitCheck(t, writer.Close()) }()
			checkSplitRegistrationRollback(t, source, auth, issuer, p, proof, session, password)
			return
		}
		if scenario == "staleAnchor" || scenario == "tornAnchor" {
			path := path + ".audit-anchor"
			raw, err := os.ReadFile(path)
			splitCheck(t, err)
			end := bytes.LastIndexByte(bytes.TrimSuffix(raw, []byte("\n")), '\n')
			if end < 0 {
				t.Fatal("expected a previous anchor")
			}
			if scenario == "staleAnchor" {
				raw = raw[:end+1]
			} else {
				raw = append(raw, []byte("7 torn")...)
			}
			splitCheck(t, os.WriteFile(path, raw, 0600))
			db, err := store.OpenReadOnly(ctx, source.path)
			splitCheck(t, err)
			err = db.Tx(ctx, func(tx *sql.Tx) error { return source.check(ctx, tx, p, seed.adminID, proof) })
			splitCheck(t, db.Close())
			if !errors.Is(err, tenancy.ErrUnavailable) {
				t.Error("preview accepted a stale or torn anchor")
			}
		}
		if scenario == "blockedHandoff" {
			splitCheck(t, os.Mkdir(filepath.Join(dir, "migration.handoff"), 0700))
		}
		if scenario == "expiredAfterHandoff" {
			source.keys.Clock = proofClock{s.clk, func() {
				if _, err := os.Stat(filepath.Join(dir, "migration.handoff")); err == nil && s.clk.Now().UnixMilli() < p.DeadlineMS {
					s.clk.Advance(time.Minute)
				}
			}}
		}
		if seed.usedLocal {
			first := source
			first.usedLocal = false
			if _, err := first.registerLocal(ctx, auth, issuer, p, proof, session.Token, splitLoginSource, password, dir); !errors.Is(err, tenancy.ErrUnavailable) {
				t.Fatal("first sign-in accepted an existing installation")
			}
		}
		ref, err = source.registerLocal(ctx, auth, issuer, p, proof, session.Token, splitLoginSource, password, dir)
		if scenario == "priorLogin" || scenario == "previewTeamDrift" || scenario == "previewManualDrift" || scenario == "staleAnchor" || scenario == "tornAnchor" || scenario == "blockedHandoff" || scenario == "expiredAfterHandoff" {
			defer func() { splitCheck(t, writer.Close()) }()
			var clean bool
			splitCheck(t, writer.SQL().QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM split_attempts)
				AND NOT EXISTS(SELECT 1 FROM approvals)`).Scan(&clean))
			head, headErr := issuer.Audit.Head(ctx)
			want := tenancy.ErrUnavailable
			if scenario == "blockedHandoff" || scenario == "expiredAfterHandoff" {
				want = errAdmissionUnknown
			}
			if !errors.Is(err, want) || ref != (approval.SplitOrderRef{}) || !clean ||
				headErr != nil || head != p.H0 || auth.CheckAccountSession(ctx, writer.SQL(), session.User, session.Token) != nil {
				t.Fatal("failed admission did not preserve the previous state")
			}
			if scenario == "expiredAfterHandoff" {
				held, readErr := approval.ReadSplitHandoff(ctx, source.keys.Vault, id, p.AttemptID, dir)
				splitCheck(t, readErr)
				if held.IntentRef != p.IntentRef || s.clk.Now().UnixMilli() < p.DeadlineMS {
					t.Fatal("did not interrupt between handoff and commit")
				}
				splitCheck(t, writer.Tx(ctx, func(tx *sql.Tx) error {
					if _, err := source.readRegistered(ctx, tx, held); err == nil {
						return errors.New("orphaned handoff authorized a rolled-back order")
					}
					return nil
				}))
			}
			return
		}
		splitCheck(t, err)
		if stored, err := approval.ReadSplitHandoff(ctx, source.keys.Vault, id, p.AttemptID, dir); err != nil || stored != ref {
			splitCheck(t, writer.Close())
			t.Fatal("admitted without a retained handoff")
		}
		if _, err := auth.Authenticate(ctx, session.Token); !errors.Is(err, authn.ErrSession) {
			t.Fatal("confirmation session survived admission")
		}
		s.clk.Advance(time.Second)
	} else {
		digest, err := p.Digest()
		splitCheck(t, err)
		stop := errors.New("interrupt before commit")
		for _, interrupt := range []bool{true, false} {
			confirmed := s.clk.Now()
			s.clk.Advance(time.Second)
			err := writer.Tx(ctx, func(tx *sql.Tx) error {
				bound := approval.WithSplitConfirmation(ctx, authn.Confirmation{Method: "password", At: confirmed}, seed.adminID, approval.PurposeSplitConfirmation, digest,
					func(_ context.Context, q store.Querier) (string, error) {
						if q != tx {
							return "", errors.New("unexpected writer")
						}
						return seed.adminID, nil
					})
				var e error
				ref, e = source.registerTx(bound, tx, issuer, p, seed.adminID, proof)
				if e != nil {
					return e
				}
				if interrupt {
					return stop
				}
				return nil
			})
			if !interrupt {
				splitCheck(t, err)
				break
			}
			var clean bool
			if !errors.Is(err, stop) || writer.SQL().QueryRowContext(ctx, `SELECT NOT EXISTS(SELECT 1 FROM split_attempts) AND NOT EXISTS(SELECT 1 FROM approvals WHERE id=?)`, p.ApprovalID).Scan(&clean) != nil || !clean {
				t.Fatal("incomplete register rollback")
			}
			if head, err := issuer.Audit.Head(ctx); err != nil || head != p.H0 {
				t.Fatal("authorization survived rollback")
			}
		}
	}
	splitCheck(t, writer.Close())
	if password.Len() == 0 {
		splitCheck(t, approval.WriteSplitHandoff(ctx, source.keys.Vault, ref, dir))
	}
	fresh := load()
	defer fresh.keys.Vault.Zero()
	expected, err := approval.ReadSplitHandoff(ctx, fresh.keys.Vault, id, p.AttemptID, dir)
	splitCheck(t, err)
	check := func(valid bool) {
		t.Helper()
		db, err := store.OpenReadOnly(ctx, path)
		splitCheck(t, err)
		defer func() { splitCheck(t, db.Close()) }()
		splitCheck(t, db.Tx(ctx, func(tx *sql.Tx) error {
			snap := inspectSplitDatabase(ctx, tx, path, fresh.keys)
			if !snap.Verified || snap.InstanceID != id || snap.Role.Role != "combined" {
				return errors.New("source not verified")
			}
			got, err := fresh.readRegistered(ctx, tx, expected)
			if valid {
				var none bool
				if password.Len() != 0 && (tx.QueryRowContext(ctx, "SELECT NOT EXISTS(SELECT 1 FROM main.sessions)").Scan(&none) != nil || !none) {
					return errors.New("confirmation session persisted after reopen")
				}
				if err != nil || got.Spent.Plan != p || got.Intent.ChainHead != ref.ChainHead || got.AuthenticatedMS != p.PreviewMS+1000 {
					return errors.New("committed order not recovered")
				}
			} else if !errors.Is(err, tenancy.ErrUnavailable) || got != (approval.SplitOrder{}) {
				return errors.New("accepted invalid register evidence")
			}
			return nil
		}))
	}
	check(true)
	if scenario == "ordinaryStart" {
		splitCheck(t, lock.Release())
		lock = nil
		started, err := New(ctx, s.cfg, constructionOptions(s))
		if started != nil {
			splitCheck(t, started.Close())
			t.Fatal("combined start admitted an open migration")
		}
		if !errors.Is(err, tenancy.ErrUnavailable) {
			t.Fatalf("unexpected refusal: %v", err)
		}
		lock, err = instancelock.AcquireOffline(path+".lock", nil)
		splitCheck(t, err)
		check(true)
		return
	}
	w, err := store.OpenExisting(ctx, path)
	splitCheck(t, err)
	if scenario != "damagedPhase" {
		wantPhase, wantSeq := "staging_started", ref.ChainHead.Seq+2
		switch scenario {
		case "snapshotTeamDrift", "snapshotManualDrift":
			i, err := fresh.reserve(ctx, w, expected, expected.ChainHead, "admitted", "publishing_intent")
			splitCheck(t, err)
			splitCheck(t, splitrecovery.WriteIntent(ctx, dir, fresh.keys.Vault, i))
			_, err = fresh.reserve(ctx, w, expected, expected.ChainHead, "publishing_intent", "backup_started")
			splitCheck(t, err)
			query := "UPDATE main.teams SET name='Changed after reservation'"
			if scenario == "snapshotManualDrift" {
				query = "UPDATE main.certificates SET name='Changed after reservation'"
			}
			changed, err := w.SQL().ExecContext(ctx, query)
			splitCheck(t, err)
			if n, err := changed.RowsAffected(); err != nil || n != 1 {
				t.Fatal("snapshot drift was not applied")
			}
			attempt := splitBackupAttempt{path: path, dir: dir, keys: fresh.keys, ref: expected.IntentRef}
			if r, digest, err := attempt.create(ctx, w, i); !errors.Is(err, tenancy.ErrUnavailable) || digest != "" || r != (backup.Record{}) {
				t.Fatal("backup accepted snapshot drift")
			}
			wantPhase, wantSeq = "backup_started", ref.ChainHead.Seq
		case "teamDrift", "manualDrift":
			wantPhase, wantSeq = "admitted", ref.ChainHead.Seq
			query := "UPDATE main.teams SET name='Changed after admission'"
			if scenario == "manualDrift" {
				query = "UPDATE main.certificates SET name='Changed after admission'"
			}
			result, err := w.SQL().ExecContext(ctx, query)
			splitCheck(t, err)
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				t.Fatal("inventory drift was not applied")
			}
		case "interruptedBeforeBackup":
			wantPhase, wantSeq = "backup_started", ref.ChainHead.Seq
			i, err := fresh.reserve(ctx, w, expected, expected.ChainHead, "admitted", "publishing_intent")
			splitCheck(t, err)
			splitCheck(t, splitrecovery.WriteIntent(ctx, dir, fresh.keys.Vault, i))
			_, err = fresh.reserve(ctx, w, expected, expected.ChainHead, "publishing_intent", "backup_started")
			splitCheck(t, err)
			splitCheck(t, w.Close())
			w, err = store.OpenExisting(ctx, path)
			splitCheck(t, err)
			fresh = load()
			defer fresh.keys.Vault.Zero()
		case "expired":
			wantPhase, wantSeq = "admitted", ref.ChainHead.Seq
			s.clk.Advance(time.Minute)
		case "missingHandoff":
			wantPhase, wantSeq = "admitted", ref.ChainHead.Seq
			splitCheck(t, os.Rename(filepath.Join(dir, "migration.handoff"), filepath.Join(dir, "held")))
		}
		if scenario == "intentCollision" {
			wantPhase, wantSeq = "publishing_intent", ref.ChainHead.Seq
			file, err := os.OpenFile(filepath.Join(dir, "migration.intent"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
			splitCheck(t, err)
			splitCheck(t, file.Close())
		}
		ready, err := fresh.prepareAttempt(ctx, w, dir, p.AttemptID)
		if scenario == "prepare" || scenario == "commitCell" || crash {
			splitCheck(t, err)
			if ready == nil || ready.ref != expected {
				t.Fatal("missing fresh preparation")
			}
		} else if !errors.Is(err, tenancy.ErrUnavailable) || ready != nil {
			t.Fatal("unexpected preparation result", scenario)
		}
		if again, err := fresh.prepareAttempt(ctx, w, dir, p.AttemptID); !errors.Is(err, tenancy.ErrUnavailable) || again != nil {
			t.Fatal("attempt executed twice")
		}
		var phase string
		splitCheck(t, w.SQL().QueryRowContext(ctx, `SELECT phase FROM split_attempts WHERE attempt_id=?`, p.AttemptID).Scan(&phase))
		head, err := audit.New(w, s.clk).Head(ctx)
		splitCheck(t, err)
		if phase != wantPhase || head.Seq != wantSeq {
			t.Fatalf("unexpected progress: %s, seq %d", phase, head.Seq)
		}
		splitCheck(t, w.Close())
		if scenario == "prepare" || scenario == "commitCell" || crash {
			reopened := load()
			defer reopened.keys.Vault.Zero()
			handoff, err := approval.ReadSplitHandoff(ctx, reopened.keys.Vault, id, p.AttemptID, dir)
			splitCheck(t, err)
			if handoff != ref {
				t.Fatal("handoff changed across preparation")
			}
			attempt := splitBackupAttempt{path: path, dir: dir, keys: reopened.keys, ref: handoff.IntentRef}
			var intent splitrecovery.Intent
			splitCheck(t, attempt.verify(ctx, nil, "", func(tx *sql.Tx, got splitrecovery.Intent) error {
				row, err := reopened.progress(ctx, tx, handoff, "staging_started", head)
				if err != nil || row.order.Intent != got || row.phase.Revision != 3 {
					return errors.New("staged order did not survive reopen")
				}
				intent = got
				if crash {
					return checkSplitAnchorRefusals(t, tx, attempt, &anchor, head)
				}
				return nil
			}))
			if crash {
				reservation := filepath.Join(t.TempDir(), "reserved")
				splitCheck(t, os.Chmod(filepath.Dir(reservation), 0700))
				splitCheck(t, os.Mkdir(reservation, 0700))
				root := filepath.Join(filepath.Dir(reservation), "restart")
				splitCheck(t, os.Mkdir(root, 0700))
				if terminal == "wrongKey" {
					other := newSeededSite(t)
					other.mustInit()
					if got, err := reopened.anchorPrepared(ctx, ready, &anchor, filepath.Dir(reservation), other.cfg.KEKFile); err != errAnchorRefused || got != (splitPreparedObservation{}) {
						t.Fatal("foreign key file accepted")
					}
					raw, err := os.ReadFile(path + ".audit-anchor")
					if err != nil || anchor.seq != p.H0.Seq || !bytes.Equal(raw, anchor.raw) {
						t.Fatal("key mismatch advanced the original anchor")
					}
					return
				}
				parent := captureSplitExit(t, reopened, ready, reservation, s.cfg.KEKFile, &anchor)
				if terminal == "lateProposal" {
					// Model a faulty writer that acknowledged itself, then
					// submitted the authentic proposal only after commit.
					pin := testSplitTransfer(t, reopened, attempt, handoff, intent, true, nil)
					if parent.retainFlip(ctx, pin) != tenancy.ErrUnavailable ||
						!parent.guard.reserved.empty() || !parent.guard.restart.empty() {
						t.Fatal("supervisor accepted an already committed role change")
					}
					testCommittedCell(t, attempt, pin, "", splitPreparedObservation{}, nil, splitCrashPoint{})
					return
				}
				splitCheck(t, lock.Release())
				lock = nil
				in := splitExitInput{path, dir, s.cfg.KEKFile, handoff, intent, s.clk.Now().UnixMilli(), scenario, parent.flipWork(), terminal == "hardExit"}
				if in.HardExit {
					terminal = ""
				}
				if strings.HasPrefix(terminal, "worker/") {
					checkFlipWorker(t, attempt, in, parent, &anchor, strings.TrimPrefix(terminal, "worker/"))
					return
				}
				if scenario == "exitBefore" && terminal != "" {
					checkFlipRefusal(t, in, parent, terminal)
					return
				}
				if terminal == "coordinator" || terminal == "keyLostDuringRetention" || terminal == "lostExit" {
					testSplitCoordination(t, parent, &anchor, in, attempt, reservation, s.cfg.KEKFile, terminal)
					return
				}
				var pin splitrecovery.FlipRef
				if scenario == "exitBefore" && !in.HardExit {
					run := func(scope context.Context, work splitFlipWork, propose splitProposal) (*splitReceipt, error) {
						if _, ok := scope.Deadline(); !ok || work != in.Work || scope.Err() != nil || pin != (splitrecovery.FlipRef{}) {
							t.Fatal("invalid writer dispatch")
						}
						pin = runSplitWriter(t, in, func(ref splitrecovery.FlipRef) error {
							_, err := propose(ref)
							return err
						})
						return nil, errors.New("writer exited before commit")
					}
					reject := func(splitStartExpectation) error {
						t.Fatal("interrupted writer reached completion")
						return errFlipUnknown
					}
					if parent.superviseMigration(ctx, &anchor, run, reject) != errFlipUnknown ||
						parent.guard.retained.Load() != nil ||
						parent.superviseMigration(ctx, &anchor, run, reject) != errFlipUnknown {
						t.Fatal("failed dispatch permitted completion or replay")
					}
				} else {
					pin = runSplitExit(t, in, parent)
				}
				lock, err = instancelock.AcquireOffline(path+".lock", nil)
				splitCheck(t, err)
				independent := load()
				defer independent.keys.Vault.Zero()
				attempt.keys = independent.keys
				restart, err := splitrecovery.ReadRestartRef(ctx, root, independent.keys.Vault, id)
				if err != nil || restart != pin {
					t.Fatal("writer acknowledged without a matching restart record")
				}
				// Both recovery paths must outlive the interactive deadline.
				s.clk.Advance(24 * time.Hour)
				if scenario == "exitAfter" {
					witness, err := splitrecovery.ReadFlipWitness(ctx, dir, independent.keys.Vault, pin)
					splitCheck(t, err)
					if readSplitReservation(t, attempt, reservation, witness) != splitrecovery.FlipReserved {
						t.Fatal("missing precommit reservation after writer exit")
					}
					witness.CellInventoryMAC[0] ^= 1
					if readSplitReservation(t, attempt, reservation, witness) != 0 {
						t.Fatal("reservation accepted a different cell projection")
					}
					testCommittedCell(t, attempt, pin, reservation, parent, &anchor, splitCrashPoint{terminal, s.cfg.KEKFile})
				} else {
					testInterruptedCombined(t, attempt, pin, reservation, &anchor)
				}
				return
			}
			if scenario == "prepare" {
				// A mismatched handoff consumes the shared claim even on failure.
				wrong := *ready
				wrong.ref.Digest = store.NewID("wrong")
				state := t.TempDir()
				splitCheck(t, os.Chmod(state, 0700))
				for _, slot := range []string{"reserved", "restart"} {
					splitCheck(t, os.Mkdir(filepath.Join(state, slot), 0700))
				}
				for _, request := range []*splitFreshPreparation{&wrong, ready} {
					if got, err := reopened.anchorPrepared(ctx, request, &anchor, state, s.cfg.KEKFile); err != errAnchorRefused || got != (splitPreparedObservation{}) {
						t.Fatal("foreign or reused preparation advanced the anchor")
					}
				}
				raw, err := os.ReadFile(path + ".audit-anchor")
				if err != nil || !bytes.Equal(raw, anchor.raw) || anchor.seq != p.H0.Seq || anchor.hash != p.H0.Hash {
					t.Fatal("refusal changed the preview anchor")
				}
			}
			pin := testSplitTransfer(t, reopened, attempt, handoff, intent, scenario == "commitCell", nil)
			if scenario == "commitCell" {
				independent := load()
				defer independent.keys.Vault.Zero()
				attempt.keys = independent.keys
				testCommittedCell(t, attempt, pin, "", splitPreparedObservation{}, nil, splitCrashPoint{})
				return
			}
			// Replace only the synthetic staged envelope. The new key is
			// valid for the same tenant/version and both audit heads survive.
			target := filepath.Join(filepath.Dir(path), splitStageDir, "platform.db")
			staged, err := store.OpenExisting(ctx, target)
			splitCheck(t, err)
			_, err = staged.SQL().ExecContext(ctx, `DELETE FROM tenant_keys WHERE tenant_id=? AND version=1`, intent.TenantID)
			splitCheck(t, err)
			splitCheck(t, reopened.keys.CreateTenantKey(ctx, staged, intent.TenantID))
			ring, err := reopened.keys.LoadTenantVault(ctx, staged, intent.TenantID)
			splitCheck(t, err)
			ring.Zero()
			splitCheck(t, staged.Close())
			if err := attempt.checkPrepared(ctx, intent); err == nil {
				t.Fatal("accepted different valid cell key under the same version")
			}
		} else {
			files, err := os.ReadDir(filepath.Join(dir, "backup"))
			splitCheck(t, err)
			if len(files) != 0 || !splitDestinationVacant(filepath.Dir(path)) {
				t.Fatal("continued past occupied intent")
			}
		}
		return
	}
	_, err = w.SQL().ExecContext(ctx, `UPDATE main.split_attempts SET phase_tag=zeroblob(32) WHERE attempt_id=?`, p.AttemptID)
	splitCheck(t, err)
	splitCheck(t, w.Close())
	check(false)
}
