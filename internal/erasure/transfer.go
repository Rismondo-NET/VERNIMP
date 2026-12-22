package erasure

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ErrPending means a recorded deletion has not reached the database yet. The
// next start or the next permanent deletion completes it.
var ErrPending = errors.New("the database still holds a certificate key whose deletion is not complete")

// Owner is the identity that authenticates a ledger: a database's instance and
// the key-encryption key of that database.
type Owner struct {
	Instance string
	Vault    *vault.Vault
}

// Verify authenticates the ledger beside the database at path, compares it with
// the deletions that q records and returns its keys. It writes nothing. An
// absent ledger is valid as long as the database records no deletion.
func Verify(ctx context.Context, q store.Querier, path string, owner Owner) ([]Key, error) {
	l, err := verify(ctx, q, path, owner)
	return l.keys, err
}

func verify(ctx context.Context, q store.Querier, path string, owner Owner) (ledger, error) {
	if owner.Vault == nil {
		return ledger{}, ErrLedger
	}
	l, err := read(path+Suffix, owner.Instance, owner.Vault)
	if err != nil {
		return ledger{}, err
	}
	if l.incomplete() {
		return ledger{}, ErrLedger
	}
	if err := l.checkHistory(ctx, q); err != nil {
		return ledger{}, err
	}
	for _, k := range l.keys {
		var present bool
		if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM secrets WHERE id=?)`, k.SecretID).Scan(&present); err != nil {
			return ledger{}, err
		}
		if present {
			return ledger{}, ErrPending
		}
	}
	return l, ctx.Err()
}

// Adopt hands the ledger of a converted installation to its default tenant.
// The conversion gives that database a new instance and a new key-encryption
// key and leaves the ledger as it was, bound to the previous identity. Adopt
// authenticates it with that identity and against the database's own history,
// then replaces the file in one step by the same entries, in the same order
// and with the same times, bound to the new identity. An interruption leaves
// one of the two complete files, and the next start continues from there.
// The audit event that follows ends the time in which the previous identity
// counts.
//
// Call it before anything else reads or extends the ledger. A ledger that
// neither identity authenticates stays untouched for Start to report.
func Adopt(ctx context.Context, db *store.DB, previous Owner, current *vault.Vault, aud *audit.Writer) error {
	instance, _, err := store.GetInstance(ctx, db.SQL())
	if errors.Is(err, store.ErrNotFound) {
		return nil // not initialized yet, as in replayIn
	}
	if err != nil {
		return err
	}
	path := db.Path() + Suffix
	recorded, carried, err := adoptionHistory(ctx, db.SQL())
	if err != nil {
		return err
	}
	l, err := read(path, instance, current)
	if err == nil {
		// An interruption, or the recovery after it, can leave the ledger handed
		// over without the event. Start reports a ledger that is not intact.
		if recorded || !carried || l.info == nil || l.incomplete() {
			return nil
		}
		if err := l.checkHistory(ctx, db.SQL()); errors.Is(err, ErrLedger) {
			return nil
		} else if err != nil {
			return err
		}
		return recordAdoption(ctx, aud, l)
	}
	if !errors.Is(err, ErrLedger) {
		return err
	}
	if recorded {
		return nil // the previous identity no longer counts
	}
	pending, err := CheckAdoption(ctx, db.SQL(), db.Path(), previous, current)
	if errors.Is(err, ErrLedger) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := pending.Finish(db.Path()); err != nil {
		return err
	}
	l, err = read(path, instance, current)
	if err != nil {
		return err
	}
	if err := l.checkHistory(ctx, db.SQL()); err != nil {
		return err
	}
	return recordAdoption(ctx, aud, l)
}

// adoptionHistory reports whether the database recorded the handover of its
// ledger, and whether it carried deletions over from before its conversion. A
// ledger that a tenant started itself has none.
func adoptionHistory(ctx context.Context, q store.Querier) (recorded, carried bool, err error) {
	err = q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM audit_log WHERE action=?),
		EXISTS(SELECT 1 FROM audit_log WHERE action IN `+witnessed+`
			AND seq<(SELECT max(seq) FROM audit_log WHERE action='migration.completed' AND object_type='split_attempt' AND outcome='ok'))`,
		ActionAdopted).Scan(&recorded, &carried)
	return recorded, carried, err
}

func recordAdoption(ctx context.Context, aud *audit.Writer, l ledger) error {
	return aud.Append(ctx, audit.Event{Actor: systemActor, Action: ActionAdopted, ObjectType: AlertObjectType, ObjectID: AlertObjectID,
		Outcome: audit.OutcomeOK, Detail: map[string]any{"entries": len(l.keys)}})
}

// Adoption is a verified ledger that still has to be handed over.
type Adoption struct {
	from State
	raw  []byte
}

// State names the ledger as Finish leaves it.
func (a *Adoption) State() State {
	return State{Size: int64(len(a.raw)), Hash: sha256.Sum256(a.raw)}
}

// CheckAdoption verifies the ledger beside database under the previous
// identity: complete, with every deletion that q, the same database, records
// and without a pending one. It changes nothing. The caller decides whether
// the database may still have a ledger from before its conversion.
func CheckAdoption(ctx context.Context, q store.Querier, database string, previous Owner, current *vault.Vault) (*Adoption, error) {
	instance, _, err := store.GetInstance(ctx, q)
	if err != nil {
		return nil, err
	}
	l, err := verify(ctx, q, database, previous)
	if err != nil {
		return nil, err
	}
	if l.info == nil {
		return nil, ErrLedger
	}
	raw, err := l.bind(instance, current)
	if err != nil {
		return nil, err
	}
	return &Adoption{from: l.state(), raw: raw}, nil
}

// Finish replaces exactly the ledger that CheckAdoption verified. The caller
// excludes every other writer. It can be repeated after an interruption.
func (a *Adoption) Finish(database string) error {
	path := database + Suffix
	raw, info, err := load(path)
	if err != nil {
		return err
	}
	now := ledger{raw: raw, info: info}.state()
	if now != a.from && now != a.State() {
		return ErrLedger
	}
	if err := clearCopies(path); err != nil {
		return err
	}
	if now == a.State() {
		return ledger{info: info}.flush(path)
	}
	return install(path, a.raw, nil)
}

// clearCopies removes what an interrupted install left beside path. Only a
// renamed copy ever counts, and none of them is a ledger.
func clearCopies(path string) error {
	dir := filepath.Dir(path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if random, ok := strings.CutPrefix(e.Name(), copyPrefix); ok && random != "" && strings.Trim(random, "0123456789") == "" && e.Type().IsRegular() {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	return nil
}

// bind authenticates every entry of a verified ledger for another identity.
func (l ledger) bind(instance string, v *vault.Vault) ([]byte, error) {
	out := bytes.NewBufferString(header)
	tip := ""
	for line := range strings.Lines(string(l.raw[len(header):])) {
		body := line[:strings.LastIndexByte(line, ' ')]
		mac, err := tag(v, instance, tip, body)
		if err != nil {
			return nil, err
		}
		out.WriteString(body + " " + mac + "\n")
		tip = mac
	}
	return out.Bytes(), nil
}
