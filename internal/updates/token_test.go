package updates

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const testToken = "github_pat_0123456789ABCDEFGHIJKL_0123456789abcdef0123456789abcdef0123456789abcdef012345678"

func prepareRequest(token vault.Secret) Request {
	return Request{ID: "update_tok", Action: "prepare", Version: "1.2.3", ReleaseID: 1, Token: token}
}

func TestTheTokenTravelsInTheRuntimeDirectoryAndNeverInTheRequest(t *testing.T) {
	t.Parallel()
	dir, run := t.TempDir(), t.TempDir()
	secret := vault.SecretString(testToken)
	if !ValidToken(secret) {
		t.Fatal("the test token does not match the accepted token format")
	}
	if err := Queue(dir, run, prepareRequest(secret)); err != nil {
		t.Fatal(err)
	}
	req, err := os.ReadFile(filepath.Join(dir, RequestFile))
	if err != nil || strings.Contains(string(req), testToken) || !strings.Contains(string(req), `"tokenFile":true`) {
		t.Fatalf("request: %s %v", req, err)
	}
	got, err := ParseRequest(req)
	if err != nil || !got.HasToken || !got.Token.IsZero() {
		t.Fatalf("%+v %v", got, err)
	}
	if tok, err := os.ReadFile(filepath.Join(run, TokenFile)); err != nil || string(tok) != testToken {
		t.Fatalf("token file %q %v", tok, err)
	}
	entries, _ := os.ReadDir(run)
	if len(entries) != 1 {
		t.Fatalf("a temporary token file was left: %v", entries)
	}
}

func TestAPrepareWithoutATokenAndOtherActionsCarryNoTokenFile(t *testing.T) {
	t.Parallel()
	dir, run := t.TempDir(), t.TempDir()
	if err := Queue(dir, run, prepareRequest(vault.Secret{})); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(run, TokenFile)); err == nil {
		t.Fatal("a token file without a token")
	}
	req, _ := os.ReadFile(filepath.Join(dir, RequestFile))
	if got, err := ParseRequest(req); err != nil || got.HasToken {
		t.Fatalf("%+v %v", got, err)
	}
	// An install request may not claim a token file.
	if _, err := ParseRequest([]byte(`{"id":"update_tok","action":"install","version":"1.2.3","releaseId":1,"tokenFile":true}`)); err == nil {
		t.Fatal("an install request claimed a token")
	}
}

func TestATokenWithoutARuntimeDirectoryIsRefusedAndNothingIsQueued(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	secret := vault.SecretString(testToken)
	if !ValidToken(secret) {
		t.Fatal("the test token does not match the accepted token format")
	}
	if err := Queue(dir, "", prepareRequest(secret)); err == nil {
		t.Fatal("queued a token with nowhere safe to put it")
	}
	if _, err := os.Stat(filepath.Join(dir, RequestFile)); err == nil {
		t.Fatal("a request was published")
	}
}

func TestARefusedSecondRequestLeavesTheWaitingOnesTokenAlone(t *testing.T) {
	t.Parallel()
	dir, run := t.TempDir(), t.TempDir()
	secret := vault.SecretString(testToken)
	if !ValidToken(secret) {
		t.Fatal("the test token does not match the accepted token format")
	}
	if err := Queue(dir, run, prepareRequest(secret)); err != nil {
		t.Fatal(err)
	}
	other := vault.SecretString(strings.Replace(testToken, "0123", "9999", 1))
	r := prepareRequest(other)
	r.ID = "update_second"
	if err := Queue(dir, run, r); err == nil {
		t.Fatal("replaced a waiting request")
	}
	if tok, err := os.ReadFile(filepath.Join(run, TokenFile)); err != nil || string(tok) != testToken {
		t.Fatalf("the waiting request lost its token: %q %v", tok, err)
	}
}
