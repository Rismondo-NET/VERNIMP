package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// A daemon runs the real serving loop on real ports, including TLS, the
// session cookie, the committed response, the graceful shutdown and reopening
// the database.
type daemon struct {
	t        *testing.T
	path     string
	client   *http.Client
	origin   string
	csrf     string
	password string
	ctx      context.Context
	ready    chan net.Addr
	done     chan struct{}
	err      error
}

// freeAddress is a port nobody uses now.
func freeAddress(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

func startDaemon(t *testing.T, listen string) *daemon {
	t.Helper()
	dir := t.TempDir()
	d := &daemon{t: t, path: filepath.Join(dir, "config.json"), origin: "https://" + listen, ready: make(chan net.Addr, 10), done: make(chan struct{})}
	raw, err := json.Marshal(map[string]any{
		"listen": listen, "database": "state/vernimp.db", "kek_file": "etc/kek",
		"allowed_hosts": []string{"127.0.0.1", "console.lab.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, d.path, raw)
	args := []string{"-config", d.path}
	var out strings.Builder
	if err := runInit(t.Context(), args, &out, io.Discard); err != nil {
		t.Fatal(err)
	}
	var token string
	for _, line := range strings.Split(out.String(), "\n") {
		if value := strings.TrimSpace(line); len(value) == 43 && !strings.Contains(value, " ") {
			token = value
		}
	}
	if token == "" {
		t.Fatal("no bootstrap token")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	// Whatever name the test asks by, the connection goes to the address in
	// the port of the URL. No DNS is involved.
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort("127.0.0.1", port))
	}
	d.client = &http.Client{Transport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{RootCAs: readConsoleLeaf(t, filepath.Join(dir, "state", "vernimp.db")), MinVersion: tls.VersionTLS12}}, Jar: jar, Timeout: 10 * time.Second}
	var stop context.CancelFunc
	d.ctx, stop = context.WithCancel(t.Context())
	go func() {
		defer close(d.done)
		d.err = runWithListener(d.ctx, args, io.Discard, func(a net.Addr) { d.ready <- a }, net.Listen)
	}()
	t.Cleanup(func() {
		stop()
		<-d.done
		d.client.CloseIdleConnections()
		if d.err != nil {
			t.Errorf("shutdown: %v", d.err)
		}
	})
	d.wait(listen)
	d.password = store.NewID("Console") + "!"
	d.request("POST", "bootstrap", map[string]any{"username": "admin", "token": token, "password": d.password}, 201)
	d.signIn()
	return d
}

func (d *daemon) signIn() {
	d.t.Helper()
	session := d.request("POST", "session", map[string]any{"username": "admin", "password": d.password}, 200)
	d.csrf = session["csrfToken"].(string)
}

func (d *daemon) wait(listen string) {
	d.t.Helper()
	deadline, cancel := clock.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	select {
	case address := <-d.ready:
		if address.String() != listen {
			d.t.Fatalf("the server listens on %s, want %s", address, listen)
		}
	case <-d.done:
		d.t.Fatalf("server exited early: %v", d.err)
	case <-deadline.Done():
		d.t.Fatal("timed out waiting for the listener")
	}
}

func (d *daemon) request(method, route string, body map[string]any, want int) map[string]any {
	d.t.Helper()
	var data []byte
	if body != nil {
		var err error
		if data, err = json.Marshal(body); err != nil {
			d.t.Fatal(err)
		}
	}
	req, err := http.NewRequestWithContext(d.ctx, method, d.origin+"/api/v1/"+route, bytes.NewReader(data))
	if err != nil {
		d.t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", d.csrf)
	resp, err := d.client.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		d.t.Fatalf("incomplete %s reply: %v", route, err)
	}
	if resp.StatusCode != want {
		d.t.Fatalf("%s %s returned %d, want %d: %s", method, route, resp.StatusCode, want, raw)
	}
	var view map[string]any
	if err := json.Unmarshal(raw, &view); err != nil {
		d.t.Fatalf("%s reply: %v", route, err)
	}
	return view
}

func (d *daemon) settings() map[string]any {
	d.t.Helper()
	return d.request("GET", "server-settings", nil, 200)
}

// save changes settings with the password of the administrator.
func (d *daemon) save(values map[string]any, want int) map[string]any {
	d.t.Helper()
	return d.request("PUT", "server-settings", map[string]any{"revision": d.settings()["revision"], "values": values, "ownPassword": d.password}, want)
}

// waitTrial waits until the new address can be confirmed. The listener answers
// a moment before the time for the confirmation starts.
func (d *daemon) waitTrial(listen string) map[string]any {
	d.t.Helper()
	d.wait(listen)
	deadline, cancel := clock.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	for {
		view := d.settings()
		if trial, _ := view["trial"].(map[string]any); trial == nil || trial["endsAt"] != nil {
			return view
		}
		if err := clock.Real().Sleep(deadline, 20*time.Millisecond); err != nil {
			d.t.Fatal("the trial never waited for a confirmation")
		}
	}
}

func setting(t *testing.T, view map[string]any, key string) map[string]any {
	t.Helper()
	for _, s := range view["settings"].([]any) {
		if s := s.(map[string]any); s["key"] == key {
			return s
		}
	}
	t.Fatalf("no setting %s", key)
	return nil
}

func (d *daemon) uses(key string, value any, source string) {
	d.t.Helper()
	s := setting(d.t, d.settings(), key)
	got, _ := json.Marshal(s["value"])
	want, _ := json.Marshal(value)
	if !bytes.Equal(got, want) || s["source"] != source {
		d.t.Fatalf("%s is %s from %v, want %s from %s", key, got, s["source"], want, source)
	}
}

func TestDaemonAppliesSavedSettingsAndTriesANewAddress(t *testing.T) {
	first := freeAddress(t)
	d := startDaemon(t, first)

	// An edit of the administrator-owned file cannot enter the running
	// configuration through a change made in the browser.
	pending := []byte(`{"listen":"127.0.0.1:0"}`)
	write(t, d.path, pending)

	d.save(map[string]any{"tick_seconds": 5, "dns_resolvers": []string{"10.0.0.53:53"}}, 200)
	d.wait(first)
	d.uses("tick_seconds", 5, "console")
	d.uses("dns_resolvers", []string{"10.0.0.53:53"}, "console")
	d.save(map[string]any{"tick_seconds": nil}, 200)
	d.wait(first)
	d.uses("tick_seconds", 2, "file")
	d.uses("dns_resolvers", []string{"10.0.0.53:53"}, "console")

	// A port that is taken is refused by name before anything is saved.
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	revision := d.settings()["revision"]
	for _, key := range []string{"listen", "worker_listen", "est_listen", "http_validation_listen", "tls_validation_listen"} {
		refusal := d.save(map[string]any{key: taken.Addr().String()}, 400)
		if refusal["field"] != key || !strings.Contains(refusal["error"].(string), "already uses port") {
			t.Fatalf("%s: %v", key, refusal)
		}
	}
	if d.settings()["revision"] != revision {
		t.Fatal("a refused change was saved")
	}

	// A new port and address: tried at once, confirmed only through the new
	// address.
	second := freeAddress(t)
	_, port, _ := net.SplitHostPort(second)
	public := "https://console.lab.test:" + port
	d.save(map[string]any{"listen": second, "public_url": public}, 200)
	d.origin = "https://" + second
	view := d.waitTrial(second)
	trial, _ := view["trial"].(map[string]any)
	if trial == nil || trial["address"] != public || trial["endsAt"] == nil || setting(t, view, "listen")["source"] != "trial" {
		t.Fatalf("no trial: %v", view["trial"])
	}
	d.request("PUT", "server-settings", map[string]any{"revision": view["revision"], "values": map[string]any{"tick_seconds": 9}}, 409)
	d.request("POST", "server-settings/confirm", map[string]any{}, 400)
	answer := map[string]any{"revision": trial["revision"]}
	d.request("POST", "server-settings/confirm", answer, 409) // reached by the old name
	d.origin = public
	d.signIn() // another host has its own cookie
	d.request("POST", "server-settings/confirm", map[string]any{"revision": 0}, 409)
	d.request("POST", "server-settings/confirm", answer, 200)
	d.request("POST", "server-settings/confirm", answer, 409) // sent again after a lost response
	d.uses("listen", second, "console")
	d.uses("public_url", public, "console")
	if config := d.request("GET", "auth/entra/config", nil, 200); config["redirectUri"] != public+authn.SignInCallbackPath {
		t.Errorf("unexpected sign-in callback: %v", config["redirectUri"])
	}

	// A change that is taken back returns to the confirmed values.
	third := freeAddress(t)
	_, port, _ = net.SplitHostPort(third)
	d.save(map[string]any{"listen": third, "public_url": "https://console.lab.test:" + port}, 200)
	d.origin = "https://console.lab.test:" + port
	trial = d.waitTrial(third)["trial"].(map[string]any)
	d.request("POST", "server-settings/revert", answer, 409) // the change before this one
	d.request("POST", "server-settings/revert", map[string]any{"revision": trial["revision"]}, 200)
	d.wait(second)
	d.origin = public
	d.uses("listen", second, "console")
	if reverted, _ := d.settings()["reverted"].(map[string]any); reverted == nil || !slices.Equal(reverted["keys"].([]any), []any{"listen", "public_url"}) {
		t.Fatalf("the console does not say that the change went back: %v", reverted)
	}
	if got, err := os.ReadFile(d.path); err != nil || !bytes.Equal(got, pending) {
		t.Error("the daemon changed the configuration file")
	}
}

// The way back without the console: the commands work beside the running
// service, and the service carries the reset out.
func TestSettingsCommandsShowAndResetBesideTheService(t *testing.T) {
	if os.Geteuid() > 0 {
		if err := runSettings(t.Context(), []string{"show", "-config", "x"}, io.Discard, io.Discard, clock.Real()); err == nil || !strings.Contains(err.Error(), "root") {
			t.Fatalf("not refused without root: %v", err)
		}
	}
	for _, args := range [][]string{nil, {"other"}, {"show"}, {"show", "-config", "x", "extra"}, {"reset", "-config", "x"}, {"reset", "x"}} {
		if err := runSettings(t.Context(), args, io.Discard, io.Discard, clock.Real()); err == nil {
			t.Errorf("accepted %q", args)
		}
	}
	listen := freeAddress(t)
	d := startDaemon(t, listen)
	d.save(map[string]any{"tick_seconds": 7, "staging_zones": []string{"lab.example.test"}}, 200)
	d.wait(listen)
	cfg := loadConfig(t, d.path)
	// The listener opens a moment before the service records what it uses.
	shows := func(wants ...string) {
		t.Helper()
		deadline, cancel := clock.WithTimeout(d.ctx, 30*time.Second)
		defer cancel()
		for {
			var out strings.Builder
			if err := showSettings(t, cfg, &out); err != nil {
				t.Fatal(err)
			}
			if !slices.ContainsFunc(wants, func(want string) bool { return !strings.Contains(out.String(), want) }) {
				return
			}
			if err := clock.Real().Sleep(deadline, 50*time.Millisecond); err != nil {
				t.Fatalf("show does not print %q:\n%s", wants, out.String())
			}
		}
	}
	shows("tick_seconds = 7\n  from: console\n", fmt.Sprintf("listen = %q\n  from: configuration file\n", listen))
	var out strings.Builder
	if err := resetSetting(t, cfg, "database", &out); err == nil {
		t.Fatal("reset a setting the console cannot change")
	}
	// Two commands in a row: none is lost, and each says what happened.
	for _, key := range []string{"tick_seconds", "staging_zones"} {
		out.Reset()
		if err := resetSetting(t, cfg, key, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), "The saved value of "+key+" is taken back.") {
			t.Fatalf("reset of %s: %s", key, out.String())
		}
	}
	out.Reset()
	if err := resetSetting(t, cfg, "tick_seconds", &out); err != nil || !strings.Contains(out.String(), "Nothing is saved") {
		t.Fatalf("a reset without a saved value: %q %v", out.String(), err)
	}
	d.wait(listen)
	shows("tick_seconds = 2\n  from: configuration file\n", "staging_zones = (empty)\n  from: configuration file\n")
}
