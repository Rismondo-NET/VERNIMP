package updates

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequestRejectsUntrustedFieldsAndCannotOverwrite(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	r := Request{ID: "update_first", Action: "prepare", Version: "1.2.3", ReleaseID: 1}
	if err := Queue(dir, "", r); err != nil {
		t.Fatal(err)
	}
	r.ID = "update_second"
	if err := Queue(dir, "", r); err == nil {
		t.Fatal("replaced a waiting request")
	}
	b, err := os.ReadFile(filepath.Join(dir, RequestFile))
	if err != nil {
		t.Fatal(err)
	}
	if got, err := ParseRequest(b); err != nil || got.ID != "update_first" {
		t.Fatal("original request not recoverable")
	}
	for label, replacement := range map[string]string{"path": `"version":"../1.2.3"`, "repository": `"version":"1.2.3","repository":"another/repo"`, "duplicate": `"version":"1.2.3","version":"1.2.3"`, "alias": `"Version":"1.2.3"`} {
		t.Run(label, func(t *testing.T) {
			if _, err := ParseRequest([]byte(strings.Replace(string(b), `"version":"1.2.3"`, replacement, 1))); err == nil {
				t.Fatal("accepted noncanonical request")
			}
		})
	}
	if _, err := ParseRequest(bytes.Repeat([]byte{' '}, MaxRequest+1)); err == nil {
		t.Fatal("accepted oversized request")
	}
}

// A request says when the public repository was chosen in the console. One
// without that choice keeps the form that every installed updater accepts.
func TestTheRequestSaysThatThePublicSourceWasChosen(t *testing.T) {
	t.Parallel()
	for _, public := range []bool{false, true} {
		dir := t.TempDir()
		if err := Queue(dir, "", Request{ID: "update_one", Action: "prepare", Version: "1.2.3", ReleaseID: 1, PublicSource: public}); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(dir, RequestFile))
		if err != nil {
			t.Fatal(err)
		}
		got, err := ParseRequest(b)
		if err != nil || got.PublicSource != public || bytes.Contains(b, []byte("publicSource")) != public {
			t.Errorf("%v: %+v %v %s", public, got, err, b)
		}
	}
	if err := Queue(t.TempDir(), "", Request{ID: "update_" + strings.Repeat("a", 32), Action: TenantConversion, Version: "1.2.3", PublicSource: true}); err == nil {
		t.Error("a tenant conversion carried a release source")
	}
}
