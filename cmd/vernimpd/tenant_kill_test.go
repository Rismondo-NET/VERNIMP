package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// convertForCrash converts a new installation with the commands of the built
// server and leaves its published first launch.
func (h *crashHost) convertForCrash(t *testing.T) {
	t.Helper()
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	config := filepath.Join(h.root, "config.json")
	var printed, log bytes.Buffer
	cfg, err := app.LoadConfig(config)
	check(err)
	quiet := logging.New(io.Discard, slog.LevelError)
	check(app.Init(ctx, cfg, app.InitOptions{Stdout: &printed, Log: quiet, Clock: clock.Real(), Version: crashVersion}))
	a, err := app.New(ctx, cfg, options(quiet))
	check(err)
	trust := x509.NewCertPool()
	trust.AppendCertsFromPEM(a.CA.CertificatePEM())
	h.client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: trust, ServerName: "console.example.test"}}}
	for _, word := range regexp.MustCompile(`[A-Za-z0-9_-]{32,}`).FindAllString(printed.String(), -1) {
		if _, err = a.Auth.Bootstrap(ctx, vault.SecretString(word), "admin", vault.SecretString(h.password)); err == nil {
			break
		}
	}
	check(errors.Join(err, a.Close()))

	s := tenantSetup{config: config, root: filepath.Join(h.root, "tenant"), cold: filepath.Join(h.root, "cold")}
	for _, dir := range []string{"", "attempt", "attempt/backup", "state", "state/reserved", "state/restart", "first", "records", "history", "authority"} {
		check(os.Mkdir(filepath.Join(s.root, dir), 0700))
	}
	check(os.Mkdir(s.cold, 0700))
	check(os.WriteFile(h.authority(supervisorLock), nil, 0600))
	id, admin, token, err := app.PrepareTenantSource(ctx, cfg, clock.Real(), s.cold, "admin", vault.SecretString(h.password))
	check(err)
	defer token.Zero()

	cmd := h.command("tenant-convert", "-config", config, "-authority", filepath.Dir(h.authority(supervisorLock)))
	cmd.Stderr = &log
	in, err := cmd.StdinPipe()
	check(err)
	out, err := cmd.StdoutPipe()
	check(err)
	check(cmd.Start())
	send := func(data []byte) {
		check(binary.Write(in, binary.BigEndian, uint32(len(data))))
		_, err := in.Write(data)
		check(err)
	}
	launch := s.launch(id)
	launch.Version = crashVersion
	request, err := json.Marshal(conversionRequest{Launch: launch, Admin: admin, Name: "Default", Cold: s.cold})
	check(err)
	send(request)
	send(token.Reveal())
	line, err := bufio.NewReader(out).ReadBytes('\n')
	if err != nil {
		t.Fatalf("no conversion plan: %v\n%s", err, &log)
	}
	digest := sha256.Sum256(bytes.TrimSuffix(line, []byte("\n")))
	send([]byte(hex.EncodeToString(digest[:])))
	send([]byte(h.password))
	check(in.Close())
	if err := cmd.Wait(); err != nil {
		t.Fatalf("conversion: %v\n%s", err, &log)
	}
}

const crashVersion = "0.1.37"

type crashHost struct {
	binary, root, address, password string
	client                          *http.Client
	fault                           error          // of the last request
	cookies                         []*http.Cookie // of confirmed sign-ins
}

func newCrashHost(t *testing.T) *crashHost {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := &crashHost{root: t.TempDir(), address: l.Addr().String(), password: store.NewID("test")}
	h.binary = filepath.Join(h.root, "vernimpd")
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{"listen": h.address, "database": "data/state.db", "kek_file": "key/kek", "allowed_hosts": []string{"console.example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(os.Mkdir(filepath.Join(h.root, "data"), 0700), os.Mkdir(filepath.Join(h.root, "key"), 0700),
		os.WriteFile(filepath.Join(h.root, "config.json"), body, 0600)); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("go", "build", "-o", h.binary, "-ldflags=-X main.version="+crashVersion, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	h.convertForCrash(t)
	return h
}

func (h *crashHost) command(args ...string) *exec.Cmd {
	cmd := exec.Command(h.binary, args...)
	cmd.Env = []string{}
	return cmd
}

func (h *crashHost) authority(name string) string {
	return filepath.Join(h.root, "tenant", "authority", name)
}

// start runs the supervisor in its own process group, like its unit does.
func (h *crashHost) start(t *testing.T, log *bytes.Buffer) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("setsid", h.binary, "tenant-supervisor", "-config", filepath.Join(h.root, "config.json"), "-authority", filepath.Join(h.root, "tenant", "authority"))
	cmd.Stderr = log
	cmd.Env = []string{}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd
}

func (h *crashHost) request(method, path, body string, cookie *http.Cookie) (*http.Response, error) {
	req, err := http.NewRequest(method, "https://"+h.address+"/api/v1/"+path, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Host = "console.example.test"
	req.Header.Set("Origin", "https://console.example.test")
	req.Header.Set("Content-Type", "application/json")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	res, err := h.client.Do(req)
	if err != nil {
		return nil, err
	}
	_, err = io.Copy(io.Discard, res.Body)
	return res, errors.Join(err, res.Body.Close())
}

// signIn returns the status, or 0 while nothing answers.
func (h *crashHost) signIn(t *testing.T) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"username": "admin", "password": h.password})
	if err != nil {
		t.Fatal(err)
	}
	res, err := h.request(http.MethodPost, "session", string(body), nil)
	if err != nil {
		h.fault = err
		return 0
	}
	if res.StatusCode == http.StatusOK {
		i := slices.IndexFunc(res.Cookies(), func(c *http.Cookie) bool { return c.Name == httpapi.CookieName })
		if i < 0 {
			t.Fatal("sign-in without a session")
		}
		h.cookies = append(h.cookies, res.Cookies()[i])
	}
	return res.StatusCode
}

func (h *crashHost) waitReady(t *testing.T, log *bytes.Buffer) {
	t.Helper()
	for range 100 {
		switch code := h.signIn(t); code {
		case http.StatusOK:
			return
		case 0:
			_ = clock.Real().Sleep(t.Context(), 100*time.Millisecond)
		default:
			t.Fatalf("sign-in returned %d\n%s", code, log)
		}
	}
	t.Fatalf("the service did not start: %v\n%s", h.fault, log)
}

// TestSupervisorKilled ends the installed process tree with SIGKILL and
// expects the next start to serve again by itself, with every sign-in that
// was confirmed before.
func TestSupervisorKilled(t *testing.T) {
	t.Parallel()
	if runtime.GOOS != "linux" {
		// Only Linux hosts the tenant service. Everywhere else it refuses.
		config, dir, _ := supervisorFixture(t)
		if superviseTenants(t.Context(), config, dir, supervisedProcess()) == nil {
			t.Fatal("tenant service started on an unsupported system")
		}
		return
	}
	h := newCrashHost(t)
	for round := range 12 {
		var log bytes.Buffer
		cmd := h.start(t, &log)
		delay := time.Duration(rand.IntN(1500)) * time.Millisecond
		if round%3 == 0 {
			h.waitReady(t, &log)
			delay = time.Duration(rand.IntN(200)) * time.Millisecond
		}
		_ = clock.Real().Sleep(t.Context(), delay)
		if round%6 == 3 {
			// Only the supervisor dies. The writer it left behind still owns
			// the databases, so no second one may start.
			if err := cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			var second bytes.Buffer
			other := h.start(t, &second)
			if other.Wait() == nil || !strings.Contains(second.String(), errTenantChild.Error()) {
				t.Fatalf("started beside a running writer\n%s", &second)
			}
			if h.signIn(t) != http.StatusOK {
				t.Fatal("the running writer was disturbed")
			}
		}
		if out, err := exec.Command("kill", "-KILL", "--", "-"+strconv.Itoa(cmd.Process.Pid)).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		_ = cmd.Wait()
	}
	var log bytes.Buffer
	cmd := h.start(t, &log)
	h.waitReady(t, &log)
	if len(h.cookies) < 6 {
		t.Fatal("too few confirmed sign-ins")
	}
	for _, cookie := range h.cookies {
		if res, err := h.request(http.MethodGet, "session", "", cookie); err != nil || res.StatusCode != http.StatusOK {
			t.Fatalf("a confirmed sign-in was lost: %v %v", res, err)
		}
	}
	// A clean stop still publishes its exact successor.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("clean stop: %v\n%s", err, &log)
	}
	if _, err := os.Lstat(h.authority(supervisorReady)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(h.authority(supervisorBusy)); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("claim left after a clean stop")
	}
}
