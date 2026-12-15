package acmeserver

import (
	"context"
	"crypto/elliptic"
	"errors"
	"strings"
	"testing"

	lego "github.com/go-acme/lego/v4/acme/api"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestACMERenewalInventory(t *testing.T) {
	t.Parallel()
	f := setup(t, clock.Real(), func(context.Context, Profile, Proof) error { return nil })
	createProfile := func(name string) Profile {
		t.Helper()
		p := testProfile(name, f.caID, dns01)
		p.Identifiers = []string{"*.example.test"}
		p.KeyTypes = []string{"ecdsa-p256", "ecdsa-p384"}
		p, err := f.server.CreateProfile(f.ctx, "admin", p)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	profile := createProfile("Original")
	core, _ := f.enroll(t, profile)
	first := issueEnrollmentVersion(t, f, core, elliptic.P256(),
		[]string{"node.example.test", "alt.example.test"}, []string{"node.example.test", "alt.example.test"})

	t.Run("same identifier set adds a version", func(t *testing.T) {
		next := issueEnrollmentVersion(t, f, core, elliptic.P384(),
			[]string{"alt.example.test", "node.example.test"}, []string{"NODE.example.test", "ALT.example.test"})
		if next.CertificateID != first.CertificateID || next.ID == first.ID {
			t.Fatal("renewal must append a new version to the existing inventory entry")
		}
		history, err := store.ListVersions(f.ctx, f.server.db(), first.CertificateID)
		if err != nil {
			t.Fatal(err)
		}
		if len(history) != 2 || history[0].ID != next.ID || history[1].ID != first.ID {
			t.Fatal("inventory history must contain both issued versions in order")
		}
		certificate, err := store.GetCertificate(f.ctx, f.server.db(), first.CertificateID)
		if err != nil || certificate.KeyPolicy != "ecdsa-p384" {
			t.Fatalf("inventory key policy after rotation = %q, error %v", certificate.KeyPolicy, err)
		}
	})
	t.Run("different identifier set starts another certificate", func(t *testing.T) {
		different := issueEnrollmentVersion(t, f, core, elliptic.P256(),
			[]string{"node.example.test"}, []string{"node.example.test"})
		if different.CertificateID == first.CertificateID {
			t.Fatal("different identifier sets must have separate inventory entries")
		}
	})
	t.Run("different account starts another certificate", func(t *testing.T) {
		other, _ := f.enroll(t, profile)
		different := issueEnrollmentVersion(t, f, other, elliptic.P256(),
			[]string{"node.example.test", "alt.example.test"}, []string{"node.example.test", "alt.example.test"})
		if different.CertificateID == first.CertificateID {
			t.Fatal("different accounts must have separate inventory entries")
		}
	})
	t.Run("different profile starts another certificate", func(t *testing.T) {
		otherProfile := createProfile("Other profile")
		other, _ := f.enroll(t, otherProfile)
		different := issueEnrollmentVersion(t, f, other, elliptic.P256(),
			[]string{"node.example.test", "alt.example.test"}, []string{"node.example.test", "alt.example.test"})
		if different.CertificateID == first.CertificateID {
			t.Fatal("different profiles must have separate inventory entries")
		}
		// Account IDs are normally unique across profiles. Verify the lookup
		// also enforces its explicit profile boundary with the same account ID.
		order, err := getOrder(f.ctx, f.server.db(), profile.ID, first.OrderID)
		if err != nil {
			t.Fatal(err)
		}
		order.ProfileID = otherProfile.ID
		if _, err := enrolledCertificate(f.ctx, f.server.db(), order); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("order in a different profile found the first enrollment: %v", err)
		}
	})
}

func issueEnrollmentVersion(t *testing.T, f fixture, core *lego.Core, curve elliptic.Curve, names, csrNames []string) store.Version {
	t.Helper()
	order, err := core.Orders.New(names)
	if err != nil {
		t.Fatal(err)
	}
	for _, url := range order.Authorizations {
		auth, err := core.Authorizations.Get(url)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := core.Challenges.New(auth.Challenges[0].URL); err != nil {
			t.Fatal(err)
		}
		f.tick(t)
	}
	csr := csrDER(t, newKey(t, curve), csrNames...)
	if _, err := core.Orders.UpdateForCSR(order.Finalize, csr); err != nil {
		t.Fatal(err)
	}
	orderID := order.Location[strings.LastIndexByte(order.Location, '/')+1:]
	version, err := store.GetVersionByOrder(f.ctx, f.server.db(), orderID)
	if err != nil {
		t.Fatal(err)
	}
	return version
}
