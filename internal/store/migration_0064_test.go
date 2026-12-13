package store

import (
	"strings"
	"testing"
)

// Migration 0064 keeps an existing OpenID Connect configuration as it is and
// marks it as OIDC, with no SAML values and no login label.
func TestSignInProtocolUpgradeKeepsTheOIDCConfiguration(t *testing.T) {
	ctx := t.Context()
	db, err := OpenMigrationReference(ctx, 63, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	migrationFixtures(t, db, `
		INSERT INTO sign_in_settings(id,version,tenant_id,client_id,local_sign_in,active,secret_id,certificate_pem,
			pending_secret_id,pending_certificate_pem,tested_secret_id,tested_redirect_uri,tested_subject,tested_ms,updated_ms)
		VALUES(1,9,'tenant','client','break_glass_only',1,'current','first','pending','second','pending',
			'https://console.example.test/api/v1/auth/entra/callback','subject',123,456);
		INSERT INTO sign_in_flows(id,state_hash,binding_hash,purpose,credential_id,config_version,state,created_ms,expires_ms)
			VALUES('f','s','b','administration','current',9,'pending',0,1);`)
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	s, err := GetSignInSettings(ctx, db.SQL())
	if err != nil {
		t.Fatal(err)
	}
	if s.Protocol != SignInProtocolOIDC || s.LoginLabel != "" || s.SAMLEntityID != "" || s.SAMLSigningCertificate != "" {
		t.Fatalf("upgrade did not default to OIDC: %+v", s)
	}
	if !s.Active || s.Version != 9 || s.TenantID != "tenant" || s.ClientID != "client" || s.LocalSignIn != LocalSignInBreakGlass ||
		s.SecretID != "current" || s.CertificatePEM != "first" || s.PendingSecretID != "pending" || s.PendingCertificatePEM != "second" ||
		s.TestedSecretID != "pending" || s.TestedSubject != "subject" || !s.Tested.Equal(T(123)) || !s.Updated.Equal(T(456)) {
		t.Fatalf("upgrade changed the OIDC configuration: %+v", s)
	}
	f, err := GetSignInFlow(ctx, db.SQL(), "f")
	if err != nil || f.CredentialID != "current" || f.ConfigVersion != 9 {
		t.Fatalf("upgrade changed a flow: %+v %v", f, err)
	}
	if _, err := db.SQL().ExecContext(ctx, `UPDATE sign_in_settings SET protocol='ldap' WHERE id=1`); err == nil {
		t.Fatal("stored an unknown protocol")
	}
	if err := db.migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if again, err := GetSignInSettings(ctx, db.SQL()); err != nil || again.Protocol != SignInProtocolOIDC || again.Version != 9 {
		t.Fatalf("second migrate changed the settings: %+v %v", again, err)
	}
}

// SAML settings round-trip, an empty protocol is written as OIDC, and a SAML
// flow can carry its own synthetic credential identifier.
func TestSignInSettingsStoreTheProtocolAndSAMLValues(t *testing.T) {
	ctx := t.Context()
	db := open(t)
	q := db.SQL()
	cert := "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
	saml := SignInSettings{Version: 1, LocalSignIn: LocalSignInAll, SessionMinutes: DefaultSessionMinutes,
		Protocol: SignInProtocolSAML, LoginLabel: "Sign in with Okta", SAMLEntityID: "https://idp.example.test/entity",
		SAMLSigningCertificate: cert, Updated: T(1000)}
	if err := PutSignInSettings(ctx, q, saml); err != nil {
		t.Fatal(err)
	}
	got, err := GetSignInSettings(ctx, q)
	if err != nil || got.Protocol != SignInProtocolSAML || got.LoginLabel != saml.LoginLabel ||
		got.SAMLEntityID != saml.SAMLEntityID || got.SAMLSigningCertificate != cert || got.TenantID != "" || got.ClientID != "" {
		t.Fatalf("SAML settings: %+v %v", got, err)
	}
	flow := SignInFlow{ID: "sfl_saml", StateHash: "state", BindingHash: "binding", Purpose: "administration",
		CredentialID: "saml:" + strings.Repeat("a", 64), ConfigVersion: 1, State: FlowPending, Created: T(1000), Expires: T(2000)}
	if err := CreateSignInFlow(ctx, q, flow); err != nil {
		t.Fatal(err)
	}
	if f, err := GetSignInFlow(ctx, q, flow.ID); err != nil || f.CredentialID != flow.CredentialID {
		t.Fatalf("SAML flow: %+v %v", f, err)
	}

	oidc := got
	oidc.Version, oidc.Protocol, oidc.LoginLabel, oidc.SAMLEntityID, oidc.SAMLSigningCertificate = 2, "", "", "", ""
	oidc.TenantID, oidc.ClientID = "tenant", "client"
	if err := PutSignInSettings(ctx, q, oidc); err != nil {
		t.Fatal(err)
	}
	got, err = GetSignInSettings(ctx, q)
	if err != nil || got.Protocol != SignInProtocolOIDC || got.Version != 2 || got.LoginLabel != "" ||
		got.SAMLEntityID != "" || got.SAMLSigningCertificate != "" || got.TenantID != "tenant" {
		t.Fatalf("empty protocol was not stored as OIDC: %+v %v", got, err)
	}

	bad := got
	bad.Protocol = "ldap"
	if err := PutSignInSettings(ctx, q, bad); err == nil {
		t.Fatal("stored an unknown protocol")
	}
	if after, err := GetSignInSettings(ctx, q); err != nil || after.Protocol != SignInProtocolOIDC || after.Version != 2 {
		t.Fatalf("a refused write changed the settings: %+v %v", after, err)
	}
}
