package store

import (
	"context"
	"testing"
	"time"
)

func TestSignInSubjectUpgradePreservesActiveAndPreparedCredentials(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 62, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,active,secret_id,certificate_pem,
			pending_secret_id,pending_certificate_pem,tested_secret_id,tested_redirect_uri,tested_ms,updated_ms)
		VALUES(1,7,'tenant','client','break_glass_only',1,'current','first','pending','second','pending',
			'https://console.example.test/api/v1/auth/entra/callback',123,456);`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := GetSignInSettings(ctx, db.SQL())
	if err != nil {
		t.Fatal(err)
	}
	if !s.Active || s.Version != 7 || s.TenantID != "tenant" || s.ClientID != "client" || s.LocalSignIn != LocalSignInBreakGlass ||
		s.SecretID != "current" || s.CertificatePEM != "first" || s.PendingSecretID != "pending" || s.PendingCertificatePEM != "second" {
		t.Fatal("upgrade changed the active sign-in or either credential")
	}
	if s.TestedSecretID != "" || s.TestedRedirectURI != "" || s.TestedSubject != "" || !s.Tested.IsZero() {
		t.Fatal("upgrade retained an activation test without a proven identity")
	}
	s.TestedSubject, s.TestedSecretID, s.TestedRedirectURI, s.Tested = "subject", "pending", "https://console.example.test/api/v1/auth/entra/callback", T(789)
	if err := PutSignInSettings(ctx, db.SQL(), s); err != nil {
		t.Fatal(err)
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := GetSignInSettings(ctx, db.SQL())
	if err != nil || got.TestedSubject != s.TestedSubject || !got.Tested.Equal(s.Tested) {
		t.Fatalf("new test did not survive restart: %v", err)
	}
}

// A confirmation is spent once, and only by what it was given for: each of the
// conditions is checked on its own, whatever else would also refuse it.
func TestAConfirmationIsSpentOnceAndOnlyByWhatItWasGivenFor(t *testing.T) {
	ctx := context.Background()
	db := open(t)
	q := db.SQL()
	signedIn := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	flow := SignInFlow{ID: "sfl_one", StateHash: "state", BindingHash: "binding", Purpose: "approval", UserID: "usr_a", SessionHash: "session",
		RequestHash: "request", ConfigVersion: 1, State: FlowPending, Created: signedIn, Expires: signedIn.Add(10 * time.Minute)}
	if err := CreateSignInFlow(ctx, q, flow); err != nil {
		t.Fatal(err)
	}
	use := func(purpose, user, session, request string, notBefore time.Time) bool {
		t.Helper()
		ok, err := UseSignInFlow(ctx, q, flow.ID, purpose, user, session, request, notBefore)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	good := func() bool { return use("approval", "usr_a", "session", "request", signedIn) }
	if good() {
		t.Fatal("a pending flow was spent")
	}
	// One exchange, and none after the flow expired.
	if ok, err := ClaimSignInFlow(ctx, q, flow.ID, flow.Expires); err != nil || ok {
		t.Fatalf("an expired flow was claimed: %v %v", ok, err)
	}
	if ok, err := ClaimSignInFlow(ctx, q, flow.ID, signedIn); err != nil || !ok {
		t.Fatalf("claim: %v %v", ok, err)
	}
	if ok, err := ClaimSignInFlow(ctx, q, flow.ID, signedIn); err != nil || ok {
		t.Fatalf("claimed twice: %v %v", ok, err)
	}
	if err := FinishSignInFlow(ctx, q, flow.ID, FlowConfirmed, "", signedIn); err != nil {
		t.Fatal(err)
	}
	for name, spent := range map[string]bool{
		"another purpose": use("update_install", "usr_a", "session", "request", signedIn),
		"another user":    use("approval", "usr_b", "session", "request", signedIn),
		"another session": use("approval", "usr_a", "other", "request", signedIn),
		"another request": use("approval", "usr_a", "session", "other", signedIn),
		"too old":         use("approval", "usr_a", "session", "request", signedIn.Add(time.Millisecond)),
	} {
		if spent {
			t.Errorf("%s spent the confirmation", name)
		}
	}
	if !good() {
		t.Fatal("the confirmation could not be spent")
	}
	if good() {
		t.Error("spent twice")
	}
}
