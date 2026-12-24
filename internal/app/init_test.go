package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var tokenLine = regexp.MustCompile(`(?m)^  ([A-Za-z0-9_-]{43})$`)
var fingerprintLine = regexp.MustCompile(`(?m)^  ((?:[0-9A-F]{2}:){31}[0-9A-F]{2})$`)

// scan lists every file under dir whose bytes contain needle.
func scan(t *testing.T, dir string, needle []byte) []string {
	t.Helper()
	var hits []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(raw, needle) {
			hits = append(hits, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func TestInitFromNothingMakesAFirstStartPossible(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	out := s.mustInit()

	// The key: 256 random bits, readable by its owner only.
	key := s.read(s.cfg.KEKFile)
	if len(key) != 32 {
		t.Fatalf("key file holds %d bytes", len(key))
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(s.cfg.KEKFile); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("key file mode: %v %v", st, err)
		}
	}
	matches, err := filepath.Glob(s.cfg.KEKFile + ".new-*")
	if err != nil || len(matches) != 0 {
		t.Errorf("a temporary key file is left: %v", matches)
	}

	// What it prints: the CA fingerprint and a token, with their lifetime.
	token := tokenLine.FindStringSubmatch(out)
	fp := fingerprintLine.FindStringSubmatch(out)
	if token == nil || fp == nil {
		t.Fatalf("the output has no token or no fingerprint:\n%s", out)
	}
	if !strings.Contains(out, "valid for 2h0m0s") {
		t.Errorf("the token's lifetime is not stated:\n%s", out)
	}

	// The server starts on what init made, with the CA that init printed.
	a := s.open()
	defer a.Close()
	if a.CA == nil {
		t.Fatal("no internal CA after init")
	}
	if got := colonFingerprint(a.CA.Fingerprint()); got != fp[1] {
		t.Errorf("printed fingerprint %s, CA %s", fp[1], got)
	}
	if id := a.InstanceID(context.Background()); !strings.HasPrefix(id, "inst_") || !strings.Contains(a.CA.Certificate().Subject.CommonName, id) {
		t.Errorf("instance id %q is not in the CA's name %q", id, a.CA.Certificate().Subject.CommonName)
	}
	for _, check := range []struct {
		what string
		run  func() error
	}{
		{"the console certificate", func() error { _, err := store.GetConsoleCertificate(context.Background(), a.DB.SQL()); return err }},
		{"the instance", func() error { _, _, err := store.GetInstance(context.Background(), a.DB.SQL()); return err }},
	} {
		if err := check.run(); err != nil {
			t.Errorf("%s: %v", check.what, err)
		}
	}
	alerts, err := store.ListAlerts(context.Background(), a.DB.SQL())
	if err != nil || len(alerts) != 0 {
		t.Errorf("a first start after init opens alerts (the audit anchor and the chain must agree): %v %v", alerts, err)
	}
	if v, err := a.Audit.Verify(context.Background()); err != nil || !v.OK {
		t.Errorf("audit chain after init: %+v %v", v, err)
	}
	// The token is the one the server accepts, once.
	if _, err := a.Auth.Bootstrap(context.Background(), vault.SecretString(token[1]), "admin", vault.SecretString("CANARY-first-password-91ac")); err != nil {
		t.Fatalf("the printed token does not create the first administrator: %v", err)
	}
	if _, err := a.Auth.Bootstrap(context.Background(), vault.SecretString(token[1]), "second", vault.SecretString("CANARY-second-password-91ac")); err == nil {
		t.Error("the token worked twice")
	}

	// Nothing secret anywhere but the terminal: not in the log, the audit rows,
	// the anchor, the database, the API answers.
	secrets := map[string][]byte{"token": []byte(token[1]), "key-encryption key": key, "CA fingerprint (colons)": []byte(fp[1]),
		"CA fingerprint (hex)": []byte(a.CA.Fingerprint())}
	logs := s.logs.String()
	rows, _, err := a.Audit.Recent(context.Background(), 500)
	if err != nil {
		t.Fatal(err)
	}
	var audited strings.Builder
	for _, r := range rows {
		fmt.Fprintf(&audited, "%s %s %s %v\n", r.Action, r.ObjectType, r.ObjectID, r.Detail)
	}
	anchor := string(s.read(a.anchorPath()))
	api := httptest.NewRecorder()
	a.API.Handler().ServeHTTP(api, httptest.NewRequest("GET", "http://console.lab.test/api/v1/internal-ca", nil))
	pem := api.Body.String()
	health := httptest.NewRecorder()
	a.API.Handler().ServeHTTP(health, httptest.NewRequest("GET", "http://console.lab.test/api/v1/health", nil))
	for name, secret := range secrets {
		for where, text := range map[string]string{"log": logs, "audit": audited.String(), "anchor": anchor, "internal-ca answer": pem} {
			if strings.Contains(text, string(secret)) && name != "CA fingerprint (hex)" {
				t.Errorf("%s is in the %s", name, where)
			}
		}
	}
	for name, text := range map[string]string{"log": logs, "audit": audited.String(), "anchor": anchor} {
		if strings.Contains(strings.ToLower(text), a.CA.Fingerprint()) {
			t.Errorf("the CA fingerprint is in the %s", name)
		}
	}
	if strings.Contains(pem+health.Body.String(), "PRIVATE KEY") {
		t.Error("an API answer carries a private key")
	}
	if !strings.Contains(health.Body.String(), a.CA.Fingerprint()) {
		t.Errorf("health does not report the CA fingerprint: %s", health.Body.String())
	}
	a.Close()
	for _, name := range []string{"token", "key-encryption key"} {
		if hits := scan(t, s.dir, secrets[name]); len(hits) > 0 && name == "token" {
			t.Errorf("the %s is in files: %v", name, hits)
		} else if name != "token" {
			// the key file itself holds the key, and nothing else may
			for _, h := range hits {
				if h != s.cfg.KEKFile {
					t.Errorf("the %s is also in %s", name, h)
				}
			}
		}
	}
	if hits := scan(t, filepath.Dir(s.cfg.Database), []byte("PRIVATE KEY")); len(hits) > 0 {
		t.Errorf("a private key in the clear: %v", hits)
	}
}

func fileHash(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		return "missing"
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// stateOf describes everything init is allowed to have made, so that two
// states can be compared.
func (s *site) stateOf() string {
	s.t.Helper()
	a := s.open()
	defer a.Close()
	ctx := context.Background()
	h, err := a.Audit.Head(ctx)
	if err != nil {
		s.t.Fatal(err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "key=%s anchor=%s head=%d/%s\n", fileHash(s.t, s.cfg.KEKFile), fileHash(s.t, a.anchorPath()), h.Seq, h.Hash)
	for _, q := range []string{
		`SELECT instance_id FROM instance`,
		`SELECT cert_pem||fingerprint||key_secret_id FROM internal_ca`,
		`SELECT cert_pem||serial||key_secret_id FROM console_certificate`,
		`SELECT token_hash||expires_ms FROM bootstrap`,
		`SELECT COUNT(*) FROM secrets`,
		`SELECT COUNT(*) FROM alerts`,
	} {
		var v any
		if err := a.DB.SQL().QueryRow(q).Scan(&v); err != nil {
			v = err.Error()
		}
		fmt.Fprintf(&b, "%s => %v\n", q, v)
	}
	return b.String()
}

func TestInitTwiceChangesNothingAndSaysWhatExists(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	first := s.mustInit()
	token := tokenLine.FindStringSubmatch(first)[1]
	before := s.stateOf()

	second := s.mustInit()
	if after := s.stateOf(); after != before {
		t.Errorf("a second init changed the installation:\n--- before\n%s--- after\n%s", before, after)
	}
	for _, want := range []string{`key-encryption key\s+exists`, `database\s+exists`, `instance id\s+exists`,
		`internal CA\s+exists`, `console certificate\s+exists`, `token issued earlier`} {
		if !regexp.MustCompile(want).MatchString(second) {
			t.Errorf("the second run does not say %q:\n%s", want, second)
		}
	}
	if tokenLine.MatchString(second) || strings.Contains(second, token) {
		t.Errorf("the second run prints a token:\n%s", second)
	}
	if fp := fingerprintLine.FindStringSubmatch(second); fp == nil || fp[1] != fingerprintLine.FindStringSubmatch(first)[1] {
		t.Errorf("the second run does not print the same CA fingerprint:\n%s", second)
	}

	// Another token only on request, and the old one stops working.
	again, err := s.init(func(o *InitOptions) { o.NewToken = true })
	if err != nil {
		t.Fatal(err)
	}
	fresh := tokenLine.FindStringSubmatch(again)
	if fresh == nil || fresh[1] == token {
		t.Fatalf("-new-token did not issue a new token:\n%s", again)
	}
	a := s.open()
	if _, err := a.Auth.Bootstrap(context.Background(), vault.SecretString(token), "admin", vault.SecretString("CANARY-first-password-91ac")); err == nil {
		t.Error("the replaced token still works")
	}
	if _, err := a.Auth.Bootstrap(context.Background(), vault.SecretString(fresh[1]), "admin", vault.SecretString("CANARY-first-password-91ac")); err != nil {
		t.Errorf("the new token does not work: %v", err)
	}
	a.Close()
	// With an administrator there is no token to issue, and no pretence of one.
	if out, err := s.init(func(o *InitOptions) { o.NewToken = true }); err == nil {
		t.Errorf("a token was issued although an administrator exists:\n%s", out)
	}
	last, err := s.init(nil)
	if err != nil || tokenLine.MatchString(last) || !strings.Contains(last, "an administrator account has been made") {
		t.Errorf("init with an administrator: %v\n%s", err, last)
	}
}

func TestInitWithATokenThatRanOutIssuesAnotherOnNextRun(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	first := s.mustInit()
	s.clk.Advance(InitTokenLifetime + time.Minute)
	second := s.mustInit()
	if !tokenLine.MatchString(second) || tokenLine.FindStringSubmatch(second)[1] == tokenLine.FindStringSubmatch(first)[1] {
		t.Errorf("an expired token is not replaced:\n%s", second)
	}
}

// A database without its key, or a key without its database, is never repaired
// by making the missing half.
func TestInitStopsWhenOnlyOneOfDatabaseAndKeyExists(t *testing.T) {
	t.Parallel()
	t.Run("database without key", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		s.mustInit()
		before := fileHash(t, s.cfg.Database)
		if err := os.Remove(s.cfg.KEKFile); err != nil {
			t.Fatal(err)
		}
		out, err := s.init(nil)
		if err == nil || !strings.Contains(err.Error(), "does not") || !strings.Contains(err.Error(), "unreadable") {
			t.Fatalf("init with a database and no key: %v\n%s", err, out)
		}
		if _, err := os.Stat(s.cfg.KEKFile); err == nil {
			t.Error("a new key was made for an existing database")
		}
		if fileHash(t, s.cfg.Database) != before {
			t.Error("the database was touched")
		}
		if tokenLine.MatchString(out) {
			t.Error("a token was printed")
		}
	})
	t.Run("key without database", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		if err := os.MkdirAll(filepath.Dir(s.cfg.KEKFile), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(s.cfg.KEKFile, bytes.Repeat([]byte{7}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := s.init(nil)
		if err == nil || !strings.Contains(err.Error(), "does not exist") {
			t.Fatalf("init with a key and no database: %v\n%s", err, out)
		}
		if _, err := os.Stat(s.cfg.Database); err == nil {
			t.Error("a database was made")
		}
		if got := s.read(s.cfg.KEKFile); !bytes.Equal(got, bytes.Repeat([]byte{7}, 32)) {
			t.Error("the key file was changed")
		}
	})
	t.Run("a different key than the database was made with", func(t *testing.T) {
		t.Parallel()
		s := newSite(t)
		s.mustInit()
		before := fileHash(t, s.cfg.KEKFile)
		if err := os.WriteFile(s.cfg.KEKFile, bytes.Repeat([]byte{9}, 32), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := s.init(nil); err == nil || !strings.Contains(err.Error(), "key-encryption key") {
			t.Errorf("init with the wrong key: %v", err)
		}
		if fileHash(t, s.cfg.KEKFile) == before {
			t.Error("the test did not replace the key")
		}
	})
}

func TestInitNeverWritesAKeyIntoAnExistingFileOrACredentialPath(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.cfg.KEKFile = "/run/credentials/vernimpd.service/kek"
	if out, err := s.init(nil); err == nil || !strings.Contains(err.Error(), "kek_source_file") {
		t.Fatalf("a key under /run/credentials: %v\n%s", err, out)
	}
	if _, err := os.Stat(s.cfg.Database); err == nil {
		t.Error("a database was made although the key could not be")
	}
	// With a source file, the service reads the credential and init the source.
	s.cfg.KEKSourceFile = filepath.Join(s.dir, "etc", "kek-source")
	s.mustInit()
	if len(s.read(s.cfg.KEKSourceFile)) != 32 {
		t.Error("no key at kek_source_file")
	}
	if _, err := os.Stat(s.cfg.KEKFile); err == nil {
		t.Error("init wrote to the credential path")
	}
}

func TestInitRefusesAPublicListenAddressUnlessAllowed(t *testing.T) {
	t.Parallel()
	for _, listen := range []string{":8443", "0.0.0.0:8443", "[::]:8443", "203.0.113.5:8443", "[2001:db8::1]:8443", "100.64.1.2:8443", "console.example.org:8443"} {
		s := newSite(t)
		s.cfg.Listen = listen
		out, err := s.init(nil)
		if err == nil {
			t.Errorf("%s: accepted", listen)
			continue
		}
		if _, serr := os.Stat(s.cfg.KEKFile); serr == nil || fileHash(t, s.cfg.Database) != "missing" {
			t.Errorf("%s: refused but files were made", listen)
		}
		if out != "" {
			t.Errorf("%s: printed %q", listen, out)
		}
		if !strings.Contains(err.Error(), "-allow-public-listen") {
			t.Errorf("%s: the refusal does not name the flag: %v", listen, err)
		}
	}
	if err := CheckListenAddress("8443", false); err == nil {
		t.Error("a listen address without a host is accepted")
	}
	for _, listen := range []string{"127.0.0.1:8443", "[::1]:8443", "localhost:8443", "10.1.2.3:8443", "172.27.203.36:8443", "192.168.218.24:8443", "[fd00::24]:8443", "[fe80::1%eth0]:8443", "169.254.1.1:8443"} {
		if err := CheckListenAddress(listen, false); err != nil {
			t.Errorf("%s: %v", listen, err)
		}
	}
	s := newSite(t)
	s.cfg.Listen = "0.0.0.0:8443"
	if _, err := s.init(func(o *InitOptions) { o.AllowPublicListen = true }); err != nil {
		t.Errorf("with -allow-public-listen: %v", err)
	}
}

// The link carries the token where a browser keeps it to itself, and names the
// address that the configuration publishes.
func TestInitPrintsTheSetupLink(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.cfg.Listen, s.cfg.AllowedHosts, s.cfg.PublicURL = "10.20.0.5:8443", []string{"10.20.0.5", "console.example.test"}, ""
	first := s.mustInit()
	token := tokenLine.FindStringSubmatch(first)[1]
	if want := "https://10.20.0.5:8443/#setup=" + token; !strings.Contains(first, want) {
		t.Errorf("init does not print %s:\n%s", want, first)
	}
	if again := s.mustInit(); strings.Contains(again, "#setup=") {
		t.Errorf("a run without a new token prints a link:\n%s", again)
	}
	for _, tc := range []struct{ public, listen, host, want string }{
		{"https://console.example.test", "10.20.0.5:8443", "10.20.0.5", "https://console.example.test/#setup=T"},
		{"https://console.example.test/", "10.20.0.5:8443", "10.20.0.5", "https://console.example.test/#setup=T"},
		{"", "[fd00::5]:8443", "fd00::5", "https://[fd00::5]:8443/#setup=T"},
		{"", "127.0.0.1:0", "127.0.0.1", ""},
		{"", "10.20.0.5:8443", "", ""},
	} {
		cfg := Config{PublicURL: tc.public, Listen: tc.listen}
		if tc.host != "" {
			cfg.AllowedHosts = []string{tc.host}
		}
		if got := SetupLink(consoleOrigin(cfg), "T"); got != tc.want {
			t.Errorf("%+v: got %q", tc, got)
		}
	}
	if SetupLink("https://console.example.test", "") != "" {
		t.Error("a link without a token")
	}
}

// A caller that hands the token over itself gets it instead of the output,
// which then holds no secret and may be a file.
func TestInitGivesTheTokenToItsCaller(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	run := func(again bool) (vault.Secret, error) {
		var token vault.Secret
		err := Init(t.Context(), s.cfg, InitOptions{Stdout: f, Log: logging2(s), Clock: s.clk, Token: &token, NewToken: again})
		return token, err
	}
	token, err := run(false)
	if err != nil || len(token.Reveal()) == 0 {
		t.Fatal("no token was handed over", err)
	}
	text, err := os.ReadFile(f.Name())
	if err != nil || bytes.Contains(text, token.Reveal()) || bytes.Contains(text, []byte("#setup=")) {
		t.Fatalf("the token is in the output: %v\n%s", err, text)
	}
	if again, err := run(false); err != nil || len(again.Reveal()) != 0 {
		t.Fatal("a second run handed over a token", err)
	}
	fresh, err := run(true)
	if err != nil || len(fresh.Reveal()) == 0 {
		t.Fatal(err)
	}
	a := s.open()
	_, err = a.Auth.Bootstrap(t.Context(), fresh, "admin", vault.SecretString("CANARY-first-password-91ac"))
	a.Close()
	if err != nil {
		t.Fatal(err)
	}
	if again, err := run(true); !errors.Is(err, ErrAdministratorExists) || len(again.Reveal()) != 0 {
		t.Fatal("a token was issued although an administrator exists", err)
	}
}

func TestInitRefusesToPrintSecretsIntoAFile(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	f, err := os.Create(filepath.Join(t.TempDir(), "out.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := Init(context.Background(), s.cfg, InitOptions{Stdout: f, Log: logging2(s), Clock: s.clk}); err == nil || !strings.Contains(err.Error(), "file") {
		t.Errorf("init into a file: %v", err)
	}
	if _, err := os.Stat(s.cfg.KEKFile); err == nil {
		t.Error("something was made before the output was checked")
	}
}

// Run as root, init hands what it made to the service user and keeps the key.
func TestInitHandsTheDatabaseFilesToTheServiceUser(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.cfg.ServiceUser = "nobody-at-all"
	if _, err := s.init(func(o *InitOptions) {
		o.Euid = func() int { return 0 }
		o.LookupUser = func(string) (int, int, error) { return 0, 0, errors.New("no such user") }
	}); err == nil || !strings.Contains(err.Error(), "service_user") {
		t.Fatalf("an unknown service user: %v", err)
	}
	if _, err := os.Stat(s.cfg.KEKFile); err == nil {
		t.Error("files were made for a service user that does not exist")
	}
	s.cfg.ServiceUser = ""
	if _, err := s.init(func(o *InitOptions) { o.Euid = func() int { return 0 } }); err == nil || !strings.Contains(err.Error(), "service_user") {
		t.Fatalf("root without a service user: %v", err)
	}
	s.cfg.ServiceUser = "vernimp"
	var chowned []string
	s.mustInitWith(func(o *InitOptions) {
		o.Euid = func() int { return 0 }
		o.LookupUser = func(name string) (int, int, error) {
			if name != "vernimp" {
				return 0, 0, errors.New("no such user")
			}
			return 996, 996, nil
		}
		o.Chown = func(f *os.File, uid, gid int) error {
			path := f.Name()
			if uid != 996 || gid != 996 {
				t.Errorf("%s handed to %d:%d", path, uid, gid)
			}
			chowned = append(chowned, filepath.Base(path))
			return nil
		}
	})
	for _, want := range []string{"state", "vernimp.db", "vernimp.db.lock", "vernimp.db.audit-anchor"} {
		found := false
		for _, c := range chowned {
			found = found || c == want
		}
		if !found {
			t.Errorf("%s was not handed to the service user; got %v", want, chowned)
		}
	}
	for _, c := range chowned {
		if c == "kek" {
			t.Error("the key file was handed to the service user")
		}
	}
}

func (s *site) mustInitWith(opt func(*InitOptions)) string {
	s.t.Helper()
	out, err := s.init(opt)
	if err != nil {
		s.t.Fatalf("init: %v\n%s", err, out)
	}
	return out
}

// A request for the CA certificate needs no session, and what it gives is the
// certificate of the CA that signs the console.
func TestInternalCAEndpointGivesTheCertificateToEveryone(t *testing.T) {
	t.Parallel()
	s := newSite(t)
	s.mustInit()
	a := s.open()
	defer a.Close()
	rec := httptest.NewRecorder()
	a.API.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "https://console.lab.test/api/v1/internal-ca", nil))
	res := rec.Result()
	body, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || !bytes.Equal(body, a.CA.CertificatePEM()) || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/x-pem-file") {
		t.Errorf("GET /api/v1/internal-ca: %d %q %q", res.StatusCode, res.Header.Get("Content-Type"), body)
	}
	if bytes.Count(body, []byte("BEGIN")) != 1 || !bytes.Contains(body, []byte("BEGIN CERTIFICATE")) {
		t.Errorf("the answer is not one certificate: %s", body)
	}
	// Host allowlist still applies.
	rec = httptest.NewRecorder()
	a.API.Handler().ServeHTTP(rec, httptest.NewRequest("GET", "https://other.example/api/v1/internal-ca", nil))
	if rec.Code != http.StatusMisdirectedRequest {
		t.Errorf("another host name: %d", rec.Code)
	}
}
