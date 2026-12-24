package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/hostagent"
	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const fixtureTenant = "alpha"

// splitApp is a new installation with one tenant. There is no online
// conversion to call, so the databases get their roles here.
func splitApp(ctx context.Context, dir string, clk clock.Clock) *app.App {
	first := newApp(ctx, dir, "platform.db", clk, 1)
	cfg, p := first.Config, first.Platform
	user := store.User{ID: "worker-fixture", Username: "worker-fixture", Role: string(authz.Admin), Created: clk.Now()}
	check(store.CreateUser(ctx, p.DB.SQL(), user))
	instance := first.InstanceID(ctx)
	if instance == "" {
		instance = store.NewID("instance")
		check(store.CreateInstance(ctx, p.DB.SQL(), instance, clk.Now()))
	}
	version, err := store.LatestSchemaVersion()
	check(err)
	combined, preparing := store.DatabaseRole{Role: "combined"}, store.DatabaseRole{Role: "platform", Preparing: true}
	check(store.SetDatabaseRole(ctx, p.DB.SQL(), combined, preparing))
	check(store.CreateTenantMember(ctx, p.DB.SQL(), store.TenantMember{UserID: user.ID, Target: store.PlatformTarget, Role: user.Role, Created: clk.Now()}))
	check(store.CreateTenant(ctx, p.DB.SQL(), store.Tenant{ID: fixtureTenant, Name: fixtureTenant, Default: true, SchemaVersion: version, Created: clk.Now()}))
	check(p.Keys.CreateTenantKey(ctx, p.DB, fixtureTenant))
	ring, err := p.Keys.LoadTenantVault(ctx, p.DB, fixtureTenant)
	check(err)
	// The databases have fixed names beside each other.
	cfg.Database = filepath.Join(dir, "vernimp.db")
	db, err := store.Open(ctx, cfg.Database)
	check(err)
	check(store.SetDatabaseRole(ctx, db.SQL(), combined, store.DatabaseRole{Role: "tenant", TenantID: fixtureTenant, PlatformInstanceID: instance}))
	check(store.CreateInstance(ctx, db.SQL(), store.NewID("instance"), clk.Now()))
	check((&keystore.Keystore{Vault: ring, Clock: clk}).CheckKEK(ctx, db))
	check(db.Close())
	ring.Zero()
	check(store.SetDatabaseRole(ctx, p.DB.SQL(), preparing, store.DatabaseRole{Role: "platform"}))
	check(first.Close())
	a, err := app.New(ctx, cfg, app.Options{
		Split: true, Clock: clk, Adapters: adapters.NewRegistry(hostagent.New()), WorkerAdapter: hostagent.Type,
		Log: logging.New(io.Discard, slog.LevelError), Version: "windows-worker-test",
	})
	check(err)
	return a
}

// serveTenants answers agents with the certificate of the installation or of
// the tenant's root, as the worker listener of the product does.
func serveTenants(dir string) {
	ctx, clk := context.Background(), clock.NewFake(clock.Real().Now())
	a := splitApp(ctx, filepath.Join(dir, "tenants"), clk)
	defer a.Close()
	issued, err := a.CA.IssueServer([]string{"127.0.0.1"}, clk.Now(), 365*24*time.Hour)
	check(err)
	pair, err := tls.X509KeyPair(issued.CertPEM, issued.Key.Reveal())
	issued.Key.Zero()
	check(err)
	handler := a.API.WorkerHandler()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// net/http would take the time of the computer.
		w.Header().Set("Date", clk.Now().UTC().Format(http.TimeFormat))
		handler.ServeHTTP(w, r)
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{pair}, GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if leaf := a.API.AgentRoots.Certificate(hello.ServerName); leaf != nil {
			return leaf, nil
		}
		return &pair, nil
	}, ClientAuth: tls.RequestClientCert, Time: clk.Now, MinVersion: tls.VersionTLS12}
	server.StartTLS()
	defer server.Close()
	tenant, err := store.GetTenant(ctx, a.Platform.DB.SQL(), fixtureTenant)
	check(err)
	root, err := a.CA.AgentRoot(tenant)
	check(err)
	encode := base64.StdEncoding.EncodeToString
	enc := json.NewEncoder(os.Stdout)
	check(enc.Encode(map[string]string{"url": server.URL, "root": encode(a.CA.Certificate().Raw), "tenantroot": encode(root.Certificate().Raw)}))
	admin := a.API.SessionCell(ctx, fixtureTenant).Service.As(lifecycle.Actor{ID: "worker-fixture", Role: authz.Admin})
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		v := strings.Fields(strings.TrimPrefix(in.Text(), "\ufeff"))
		if len(v) == 0 {
			continue
		}
		switch v[0] {
		case "code":
			code, _, err := admin.CreateWorkerEnrolment(ctx, lifecycle.WorkerEnrolmentInput{Hostname: v[1], Address: "127.0.0.1", Environment: "lab"})
			check(err)
			fmt.Fprintln(os.Stdout, string(code.Reveal()))
			code.Zero()
			continue
		case "confirm":
			_, err := admin.ConfirmWorkerHost(ctx, v[1], v[2])
			check(err)
		case "reinstate":
			_, err := admin.ReinstateWorkerHost(ctx, v[1], v[2])
			check(err)
		case "advance":
			by, err := time.ParseDuration(v[1])
			check(err)
			clk.Advance(by)
			check(a.API.AgentRoots.Refresh(ctx))
		case "host":
			// What the console knows: the change to the root and the clock.
			h, err := admin.GetWorkerHost(ctx, v[1])
			check(err)
			check(enc.Encode(map[string]any{"root": h.AgentRoot, "clock": int64(h.ClockOff / time.Second), "version": h.AgentVersion}))
			continue
		case "quit":
			return
		default:
			panic("unknown fixture command")
		}
		fmt.Fprintln(os.Stdout, "ok")
	}
}
