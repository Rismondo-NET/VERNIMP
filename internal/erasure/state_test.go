package erasure

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSettle(t *testing.T) {
	entry := "sec_0123456789abcdef01234567  fp 1 tag\n"
	full := header + entry
	state := func(raw string) State {
		return ledger{raw: []byte(raw), info: fakeInfo{}}.state()
	}
	for _, tc := range []struct {
		name, file, want string
		missing, refused bool
	}{
		{name: "complete", file: full, want: full},
		{name: "torn header", file: header[:7], want: header},
		{name: "empty file", want: header},
		{name: "torn entry", file: full + entry[:9], want: full},
		{name: "only a torn entry", file: header + entry[:9], want: header},
		{name: "shorter than verified", file: header, want: full, refused: true},
		{name: "changed", file: header + "sec_1" + entry[5:], want: full, refused: true},
		{name: "not a ledger", file: "other", want: header, refused: true},
		{name: "removed", missing: true, want: full, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			database := filepath.Join(t.TempDir(), "cell.db")
			if !tc.missing {
				if err := os.WriteFile(database+Suffix, []byte(tc.file), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			for range 2 { // an interrupted start repeats it
				err := Settle(database, state(tc.want))
				if errors.Is(err, ErrLedger) != tc.refused || !tc.refused && err != nil {
					t.Fatal(err)
				}
			}
			got, err := os.ReadFile(database + Suffix)
			want := tc.want
			if tc.refused {
				want = tc.file
			}
			if tc.missing != errors.Is(err, os.ErrNotExist) || !tc.missing && !bytes.Equal(got, []byte(want)) {
				t.Fatalf("got %q", got)
			}
		})
	}
	database := filepath.Join(t.TempDir(), "cell.db")
	if err := Settle(database, State{}); err != nil || !Missing(database) {
		t.Fatal("no ledger was needed", err)
	}
	if err := os.WriteFile(database+Suffix, []byte(header), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Settle(database, State{}); !errors.Is(err, ErrLedger) {
		t.Fatal("accepted a ledger that appeared after its verification", err)
	}
}

type fakeInfo struct{ os.FileInfo }
