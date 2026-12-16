package e2e_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type updateCatalog struct{ candidate updates.Candidate }

func (g updateCatalog) Latest(context.Context, string, vault.Secret) (*updates.Candidate, error) {
	if g.candidate.Version == "" {
		return nil, updates.ErrSource
	}
	return &g.candidate, nil
}

type anonymousCatalog struct {
	called, receivedToken bool
}

func (g *anonymousCatalog) Latest(_ context.Context, _ string, token vault.Secret) (*updates.Candidate, error) {
	g.called, g.receivedToken = true, !token.IsZero()
	return nil, nil
}

func TestUpdateHoldLocalWarnings(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin, viewer := w.admin(), w.user("viewer")
	scoped, requester := w.user("scoped"), w.user("requester")
	dir := t.TempDir()
	w.app.Service.Updates.Dir = dir
	const path = "/api/v1/updates"
	hold := func(c *client) map[string]any {
		t.Helper()
		return c.must(200, "GET", path, nil)["hold"].(map[string]any)
	}
	if _, ok := hold(viewer)["localWarnings"]; ok {
		t.Fatal("summary outside a hold")
	}
	if err := os.WriteFile(filepath.Join(dir, updates.HoldFile), nil, 0600); err != nil {
		t.Fatal(err)
	}
	w.newClient().must(401, "GET", path, nil)
	scoped.must(403, "GET", path, nil)
	requester.must(403, "GET", path, nil)
	check := func(c *client, want string) {
		t.Helper()
		result := hold(c)
		b, err := json.Marshal(result["localWarnings"])
		if err != nil || result["active"] != true || string(b) != want {
			t.Fatal("unexpected warning counts or fields")
		}
	}
	check(admin, `{"expiring":0,"liveExpiring":0,"liveStale":0,"windowExpiry":0,"windowInvalid":0}`)
	db := w.app.DB.SQL()
	for _, row := range [][3]string{
		{"certificate", "a", "expiring"}, {"certificate", "b", "expiring"},
		{"consumer", "c", "live_expiring:one"}, {"consumer", "c", "live_stale:two"},
		{"consumer", "c", "delivery_window_expiry:three"}, {"consumer", "d", "delivery_window_invalid"},
		{"consumer", "e", "expiring"}, {"consumer", "e", "liveXstale:wrong"},
		{"consumer", "e", "live_stale:"}, {"system", "f", "other"},
	} {
		if err := w.app.Audit.RaiseAlert(w.ctx, db, row[0], row[1], row[2], "synthetic detail"); err != nil {
			t.Fatal(err)
		}
	}
	check(viewer, `{"expiring":2,"liveExpiring":1,"liveStale":1,"windowExpiry":1,"windowInvalid":1}`)
	if err := w.app.Audit.CloseAlert(w.ctx, db, "certificate", "b", "expiring"); err != nil {
		t.Fatal(err)
	}
	check(admin, `{"expiring":1,"liveExpiring":1,"liveStale":1,"windowExpiry":1,"windowInvalid":1}`)
}

func TestReleaseNotesStayWithAdministrators(t *testing.T) {
	w := newWorldWith(t, worldOptions{noCA: true, noDev: true})
	admin := w.admin()
	s := w.app.Service.Updates
	const notes = "Preview <em>as text</em>"
	s.Dir, s.Repository, s.Version = t.TempDir(), "example/private", "1.0.0"
	s.Source = updateCatalog{updates.Candidate{Version: "2.0.0", ReleaseID: 2, AssetID: 3, Size: 4, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64), Notes: notes}}
	const path = "/api/v1/updates"
	if admin.must(200, "POST", path+"/check", nil)["releaseNotes"] != notes {
		t.Fatal("administrator did not receive release text")
	}
	admin.must(201, "POST", "/api/v1/users", map[string]any{
		"username": "viewer", "role": "viewer", "password": adminPassword, "ownPassword": adminPassword,
	})
	reader := w.newClient()
	reader.signIn("viewer", adminPassword)
	if _, ok := reader.must(200, "GET", path, nil)["releaseNotes"]; ok {
		t.Fatal("private release text disclosed to a viewer")
	}
}

func TestPublicUpdatesIgnoreAndCanRemoveOldCredentials(t *testing.T) {
	w := newWorld(t)
	admin := w.admin()
	s := w.app.Service.Updates
	catalog := &anonymousCatalog{}
	s.Dir, s.Repository, s.Source = t.TempDir(), "example/private", catalog
	const status = "/api/v1/updates"
	const policy = status + "/policy"
	old := admin.must(200, "PUT", policy, map[string]any{"daily": false, "token": "canary_initial_token"})
	s.Repository = updates.PublicRepository
	current := admin.must(200, "GET", status, nil)
	if current["publicSource"] != true || current["tokenConfigured"] != true || current["tokenSourceChanged"] == true {
		t.Fatal("expected a stored but unused token on the public source")
	}
	admin.must(409, "PUT", policy, map[string]any{"daily": true, "policyRevision": old["policyRevision"]})
	admin.must(400, "PUT", policy, map[string]any{"daily": true, "token": "canary_replacement_token"})
	checked := admin.must(200, "POST", status+"/check", nil)
	if !catalog.called || catalog.receivedToken || checked["daily"] != false || checked["policyRevision"] != current["policyRevision"] {
		t.Fatal("the public check used a credential or the refused edit changed policy")
	}
	saved := admin.must(200, "PUT", policy, map[string]any{"daily": true, "policyRevision": checked["policyRevision"]})
	if saved["tokenConfigured"] != true || saved["daily"] != true {
		t.Fatal("editing the schedule should preserve the unused credential")
	}
	removed := admin.must(200, "PUT", policy, map[string]any{"daily": true, "token": "", "policyRevision": saved["policyRevision"]})
	if removed["tokenConfigured"] != false || removed["publicSource"] != true {
		t.Fatal("removal should leave the public source enabled")
	}
}

func TestUpdatePolicyRevisionProtectsTokenReplacements(t *testing.T) {
	w := newWorld(t)
	first, second := w.admin(), w.admin()
	s := w.app.Service.Updates
	s.Dir, s.Repository, s.Source = t.TempDir(), "example/repo", updateCatalog{}
	const status = "/api/v1/updates"
	const policy = status + "/policy"
	read := func() map[string]any { return first.must(200, "GET", status, nil) }
	revision := func(v map[string]any) string {
		t.Helper()
		r, _ := v["policyRevision"].(string)
		if r == "" {
			t.Fatal("missing policy revision")
		}
		return r
	}
	initial := revision(read())
	// Legacy clients may still omit the revision.
	saved := first.must(200, "PUT", policy, map[string]any{"daily": false, "token": "canary_initial_token"})
	if revision(saved) == initial || saved["tokenConfigured"] != true {
		t.Fatal("legacy save did not advance policy")
	}
	for _, invalid := range []any{nil, "", 42} {
		first.must(400, "PUT", policy, map[string]any{"daily": true, "policyRevision": invalid})
	}
	failed := first.must(200, "POST", status+"/check", nil)
	if failed["checkCauseCode"] != updates.CheckFailed || failed["nextCheck"] == nil {
		t.Fatal("expected a failed check and cooldown")
	}
	for _, token := range []string{"canary_first_replacement", "canary_second_replacement"} {
		stale := revision(saved)
		saved = second.must(200, "PUT", policy, map[string]any{"daily": false, "token": token, "policyRevision": stale})
		if revision(saved) == stale || saved["tokenConfigured"] != true {
			t.Fatal("token replacement did not advance policy")
		}
		if saved["state"] != updates.Ready || saved["checkCauseCode"] != updates.CheckFailed ||
			saved["lastCheck"] != failed["lastCheck"] || saved["nextCheck"] != nil {
			t.Fatal("a token replacement changed the check outcome or kept the cooldown")
		}
		first.must(409, "PUT", policy, map[string]any{"daily": true, "token": "", "policyRevision": stale})
		if v := read(); revision(v) != revision(saved) || v["daily"] != false || v["tokenConfigured"] != true {
			t.Fatal("a stale removal changed the newer policy")
		}
	}
	// Reject the audit insert after updating the token and deleting the old
	// row. The original secret and its revision must survive together.
	db := w.app.DB.SQL()
	if _, err := db.ExecContext(w.ctx, `CREATE TRIGGER refuse_update_policy BEFORE INSERT ON audit_log
		WHEN NEW.action='update.policy' BEGIN SELECT RAISE(ABORT,'fixture refuses policy audit'); END`); err != nil {
		t.Fatal(err)
	}
	first.must(500, "PUT", policy, map[string]any{"daily": true, "token": "canary_failed_rotation", "policyRevision": revision(saved)})
	if v := read(); revision(v) != revision(saved) || v["daily"] != false {
		t.Fatal("failed audit committed a policy change")
	}
	var id string
	var count int
	if err := db.QueryRowContext(w.ctx, `SELECT token_id,(SELECT count(*) FROM secrets WHERE purpose='platform-update-token')
		FROM platform_updates WHERE one=1`).Scan(&id, &count); err != nil || count != 1 {
		t.Fatalf("expected one referenced token, found %d, %v", count, err)
	}
	secret, err := s.Keys.Get(w.ctx, db, id, s.Repository, "platform-update-token")
	defer secret.Zero()
	if err != nil || string(secret.Reveal()) != "canary_second_replacement" {
		t.Fatal("newest committed token was lost")
	}
	rows, err := w.app.Audit.Rows(w.ctx, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, output := range []string{string(data), w.answers.String(), w.logs.String()} {
		if strings.Contains(output, "canary_") || strings.Contains(output, id) {
			t.Fatal("update token or its storage identifier was disclosed")
		}
	}
}

func exerciseUpdateRoutes(t *testing.T, w *world, c *client) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, updates.Inbox), 0700); err != nil {
		t.Fatal(err)
	}
	candidate := updates.Candidate{Version: "2.0.0", ReleaseID: 2, AssetID: 3, Size: 4, Commit: strings.Repeat("a", 40), Digest: strings.Repeat("b", 64)}
	s := w.app.Service.Updates
	s.Dir, s.Repository, s.Version, s.Source = dir, "example/repo", "1.0.0", updateCatalog{candidate}
	c.must(200, "GET", "/api/v1/updates", nil)
	c.must(200, "PUT", "/api/v1/updates/policy", map[string]any{"daily": false})
	c.must(200, "POST", "/api/v1/updates/check", nil)
	selection := map[string]any{"version": candidate.Version, "releaseId": candidate.ReleaseID}
	c.must(202, "POST", "/api/v1/updates/prepare", selection)
	path := filepath.Join(dir, updates.Inbox, updates.RequestFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	r, err := updates.ParseRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Token.Zero()
	dismiss := map[string]any{"requestId": r.ID}
	c.must(409, "POST", "/api/v1/updates/cancel", dismiss)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := w.app.DB.SQL().ExecContext(t.Context(), `UPDATE platform_updates SET request_ms=? WHERE request_id=?`,
		w.clk.Now().Add(-11*time.Minute).UnixMilli(), r.ID); err != nil {
		t.Fatal(err)
	}
	c.must(200, "POST", "/api/v1/updates/cancel", dismiss)
	c.must(409, "POST", "/api/v1/updates/cancel", dismiss)
	prepared := func() {
		c.must(202, "POST", "/api/v1/updates/prepare", selection)
		respondUpdate(t, dir, updates.Status{State: updates.Prepared, Installed: s.Version, Candidate: &candidate, ChangedAt: w.clk.Now()})
	}
	prepared()
	c.must(202, "POST", "/api/v1/updates/cancel", selection)
	respondUpdate(t, dir, updates.Status{State: updates.Available, Installed: s.Version, ChangedAt: w.clk.Now()})
	prepared()
	c.must(400, "POST", "/api/v1/updates/install", selection)
	// A release that is not the prepared one is refused before the password is
	// looked at.
	c.must(409, "POST", "/api/v1/updates/install", map[string]any{"version": candidate.Version, "releaseId": 99, "password": "not-the-password-at-all"})
	c.must(403, "POST", "/api/v1/updates/install", map[string]any{"version": candidate.Version, "releaseId": candidate.ReleaseID, "password": "not-the-password-at-all"})
	c.must(202, "POST", "/api/v1/updates/install", map[string]any{"version": candidate.Version, "releaseId": candidate.ReleaseID, "password": adminPassword})
	respondUpdate(t, dir, updates.Status{State: updates.Complete, Installed: candidate.Version, Candidate: &candidate, ChangedAt: w.clk.Now()})
}

// offerUpdate has the updater of exerciseUpdateRoutes report the release as
// prepared once more.
func offerUpdate(t *testing.T, w *world) {
	t.Helper()
	s := w.app.Service.Updates
	status, err := updates.ReadStatus(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	status.State, status.Installed = updates.Prepared, s.Version
	raw, err := json.Marshal(status)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, updates.StatusFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func respondUpdate(t *testing.T, dir string, s updates.Status) {
	t.Helper()
	p := filepath.Join(dir, updates.Inbox, updates.RequestFile)
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	r, err := updates.ParseRequest(raw)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Token.Zero()
	if err = os.Remove(p); err != nil {
		t.Fatal(err)
	}
	s.RequestID = r.ID
	raw, err = json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(dir, updates.StatusFile), raw, 0600); err != nil {
		t.Fatal(err)
	}
}
