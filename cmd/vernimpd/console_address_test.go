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
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Close unblocks the outgoing HTTP server's Accept without releasing the
// underlying socket to another test. The next generation resets the deadline.
type reloadListener struct{ *net.TCPListener }

func (l reloadListener) Close() error { return l.SetDeadline(time.Unix(1, 0)) }

// Use the daemon's actual serving loop, including TLS, the session cookie,
// the committed PUT response, graceful shutdown, and reopening the database.
func TestDaemonReloadsConsoleAddressInProcess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	args := []string{"-config", path}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listen := listener.Addr().String()
	defer listener.Close()
	// Each generation finishes shutdown before the next one starts.
	// Only the test owns the port, including while the database reopens.
	bind := func(network, address string) (net.Listener, error) {
		if network != "tcp" || address != listen {
			return nil, fmt.Errorf("unexpected listener %s %s", network, address)
		}
		tcp := listener.(*net.TCPListener)
		if err := tcp.SetDeadline(time.Time{}); err != nil {
			return nil, err
		}
		return reloadListener{tcp}, nil
	}
	_, port, err := net.SplitHostPort(listen)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]any{
		"listen": listen, "database": "state/vernimp.db", "kek_file": "etc/kek",
		"allowed_hosts": []string{"127.0.0.1", "console.lab.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	write(t, path, raw)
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
	roots := readConsoleLeaf(t, filepath.Join(dir, "state", "vernimp.db"))
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}, Jar: jar, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	ctx, stop := context.WithCancel(t.Context())
	ready := make(chan net.Addr, 3)
	done := make(chan struct{})
	var runErr error
	go func() {
		defer close(done)
		runErr = runWithListener(ctx, args, io.Discard, func(a net.Addr) { ready <- a }, bind)
	}()
	defer func() {
		stop()
		<-done
		if runErr != nil {
			t.Errorf("shutdown: %v", runErr)
		}
	}()
	wait := func() {
		t.Helper()
		deadline, cancel := clock.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		select {
		case address := <-ready:
			if address.String() != listen {
				t.Fatal("the listener changed")
			}
		case <-done:
			t.Fatalf("server exited early: %v", runErr)
		case <-deadline.Done():
			t.Fatal("timed out waiting for the listener")
		}
	}
	wait()
	origin := "https://" + listen
	csrf := ""
	request := func(method, route string, body map[string]any, want int) map[string]any {
		t.Helper()
		var data []byte
		if body != nil {
			var err error
			data, err = json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, origin+"/api/v1/"+route, bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", csrf)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s %s returned %d, want %d", method, route, resp.StatusCode, want)
		}
		var view map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&view); err != nil {
			t.Fatalf("incomplete %s reply: %v", route, err)
		}
		return view
	}
	password := store.NewID("Console") + "!"
	request("POST", "bootstrap", map[string]any{"username": "admin", "token": token, "password": password}, 201)
	session := request("POST", "session", map[string]any{"username": "admin", "password": password}, 200)
	csrf = session["csrfToken"].(string)
	const route = "settings/console-address"
	view := request("GET", route, nil, 200)
	// A pending edit to the administrator-owned file cannot enter the running
	// configuration through a change made in the browser.
	pending := []byte(`{"listen":"127.0.0.1:0"}`)
	write(t, path, pending)
	for _, selected := range []string{"https://console.lab.test:" + port, ""} {
		saved := request("PUT", route, map[string]any{"serverUrl": selected, "revision": view["revision"]}, 202)
		if saved["serverUrl"] != selected {
			t.Fatal("the response did not confirm the requested address")
		}
		wait()
		view = request("GET", route, nil, 200)
		if view["publicUrl"] != selected || view["serverUrl"] != selected || view["defaultUrl"] != "" {
			t.Fatalf("unexpected address after reload: %v", view)
		}
		redirect := selected
		if redirect == "" {
			redirect = origin
		}
		config := request("GET", "auth/entra/config", nil, 200)
		if config["redirectUri"] != redirect+authn.SignInCallbackPath {
			t.Errorf("unexpected sign-in callback after reload: %v", config["redirectUri"])
		}
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, pending) {
		t.Error("the daemon changed the configuration file")
	}
}
