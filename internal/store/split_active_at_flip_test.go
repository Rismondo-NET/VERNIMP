package store

import (
	"database/sql"
	"strings"
	"testing"
)

func TestCheckSplitActiveAtFlip(t *testing.T) {
	t.Parallel()
	img := splitPlatformImage(t, newInactiveFixture(t))
	pin := strings.Repeat("b", 64)
	for _, tc := range []struct {
		name string
		seq  int64
		hash string
		want error
	}{
		{"bootstrap", 11, pin, nil},
		{"login", 12, pin, nil},
		{"before", 10, pin, ErrConflict},
		{"later", 13, pin, nil},
		{"zero", 12, strings.Repeat("0", 64), ErrConflict},
		{"upper", 12, strings.Repeat("B", 64), ErrConflict},
		{"nonhex", 12, strings.Repeat("g", 64), ErrConflict},
		{"short", 12, pin[:63], ErrConflict},
		{"nul", 12, pin[:63] + "\x00", ErrConflict},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := img.openPlatform(t)
			check := func(tx *sql.Tx, seq int64, hash string, want error) {
				t.Helper()
				before := transientChanges(t, tx)
				got := CheckSplitActiveAtFlip(t.Context(), tx, f.installation, f.attempt, f.approval, projectTenant, splitAdminNamed, seq, hash)
				if got != want || transientChanges(t, tx) != before {
					t.Fatalf("pinned platform read: got %v, want %v without writes", got, want)
				}
			}
			tx := inventoryTx(t, f.staged.SQL())
			platformOK(t, finishPlatformFixture(t.Context(), tx, f))
			e := f.activationEvent()
			e.detail["flip_seq"], e.detail["flip_hash"] = tc.seq, tc.hash
			e.appendTo(t, tx)
			check(tx, tc.seq, tc.hash, ErrConflict)
			platformOK(t, tx.Commit())
			reader := splitUsersReader(t, f.staged)
			check(reader, tc.seq, tc.hash, tc.want)
			if tc.want == nil {
				check(reader, tc.seq+1, pin, ErrConflict)
				check(reader, max(tc.seq-1, 11), pin, map[bool]error{false: ErrConflict}[tc.seq == 11])
				check(reader, tc.seq, strings.Repeat("c", 64), ErrConflict)
				check(reader, tc.seq, "", ErrConflict)
			}
			if tc.seq == 11 {
				f.checkActive(t, reader, nil)
			} else {
				f.checkActive(t, reader, ErrConflict)
			}
		})
	}
}
