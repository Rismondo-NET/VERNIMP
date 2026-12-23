package backup

import (
	"path/filepath"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestRestorePausesRunningCAReissue(t *testing.T) {
	limitBackup(t)
	f := newFixture(t, "")
	q := f.db.SQL()
	must(t, store.CreateCAProfile(f.ctx, q, store.CAProfile{ID: "reissued-ca", Name: "Reissued CA", Environment: store.EnvLab, Created: f.clk.Now()}))
	for _, r := range [][2]string{{"done", "finished"}, {"open", "running"}} {
		_, err := q.ExecContext(f.ctx, `INSERT INTO ca_reissues(id,ca_profile_id,target_ca_profile_id,key_policy,state,note,actor,created_ms)
			VALUES(?,'reissued-ca','reissued-ca','',?,'','admin',0)`, r[0], r[1])
		must(t, err)
	}
	_, archive, _ := f.make(t, 0)
	dst := filepath.Join(t.TempDir(), "restored.db")
	_, err := Restore(f.ctx, RestoreOptions{Database: dst, From: archive, KEKFile: f.keyPath, Clock: f.clk})
	must(t, err)
	db, err := store.Open(f.ctx, dst)
	must(t, err)
	defer db.Close()
	for id, want := range map[string]string{"done": store.ReissueFinished, "open": store.ReissuePaused} {
		r, err := store.GetCAReissue(f.ctx, db.SQL(), id)
		must(t, err)
		if r.State != want || (r.Note != "") != (id == "open") {
			t.Errorf("%s is %s with the note %q after a restore", id, r.State, r.Note)
		}
	}
}
