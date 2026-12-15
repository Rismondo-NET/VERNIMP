package acme

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/dbfixture"
)

func TestRejectedCredentialStopsIssuerContact(t *testing.T) {
	t.Parallel()
	s := &Issuer{DNS: dnsprovider.NewRegistry()}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"CA session", func() error {
			_, err := s.session(t.Context(), store.CAProfile{Name: "CA", Status: store.StatusCredentialRejected})
			return err
		}},
		{"DNS provider", func() error {
			_, err := s.provider(t.Context(), store.DNSProfile{Name: "DNS", Status: store.StatusCredentialRejected})
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); remote.KindOf(err) != remote.Terminal || cause.Of(err).Code != cause.CredentialRejected {
				t.Fatalf("want terminal credential refusal before opening the client, got %v", err)
			}
		})
	}
}

func TestCredentialRejectionIsAuditedOncePerProfile(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	dbPath := filepath.Join(t.TempDir(), "credentials.db")
	dbfixture.Seed(t, dbPath)
	db, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	clk := clock.NewFake(time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC))
	s := &Issuer{DB: db, Audit: audit.New(db, clk)}
	if err := store.CreateCAProfile(ctx, db.SQL(), store.CAProfile{
		ID: "ca", Name: "ca", Environment: store.EnvLab, Created: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateDNSProfile(ctx, db.SQL(), store.DNSProfile{
		ID: "dns", Name: "dns", Environment: store.EnvLab, Created: clk.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	for kind, id := range map[string]string{"ca_profile": "ca", "dns_profile": "dns"} {
		t.Run(kind, func(t *testing.T) {
			for range 2 {
				if err := s.reject(ctx, kind, id, &remote.Error{Kind: remote.Unauthorized, Msg: "credential refused"}); err != nil {
					t.Fatal(err)
				}
			}
			var events int
			if err := db.SQL().QueryRowContext(ctx, `SELECT count(*) FROM audit_log WHERE action='credential.rejected' AND object_id=?`, id).Scan(&events); err != nil {
				t.Fatal(err)
			}
			if events != 1 {
				t.Fatalf("credential rejection was audited %d times", events)
			}
		})
	}
}
