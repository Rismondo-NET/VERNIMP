package awsacm

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/testutil/acmdouble"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func TestACMPlaceKey(t *testing.T) {
	a := New(nil)
	for _, current := range []pki.KeyPolicy{"", "unknown", pki.RSA2048, pki.RSA3072, pki.ECDSAP256} {
		place := adapters.Binding{Kind: Kind, Params: map[string]string{ParamARN: "selection"}, CurrentKey: current}
		for _, next := range append(pki.LeafKeyPolicies(), pki.RSA2048, "") {
			err := a.CheckPlaceKey(place, next)
			refused := current != "" && current != "unknown" && next != "" && current != next
			if (err != nil) != refused || refused && cause.Of(err).Code != cause.SetupKeyDiffers {
				t.Errorf("current %q, next %q: %v", current, next, err)
			}
		}
	}
}

func TestACMReimport(t *testing.T) {
	clk := clock.NewFake(time.Unix(1800000000, 0))
	d := acmdouble.Start(t, clk, acmdouble.Options{})
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: d.Roots, MinVersion: tls.VersionTLS12}}
	t.Cleanup(tr.CloseIdleConnections)
	target := adapters.Target{
		HTTP: &http.Client{Transport: tr}, Now: clk.Now, ProfileID: "test", FixedBaseURLs: d.Origins,
		Config: map[string]string{regionField: acmdouble.Region, accountField: acmdouble.Account},
		Token:  vault.SecretString(acmdouble.Token(false)),
	}
	t.Cleanup(target.Token.Zero)
	a := New(nil)
	key := func(policy pki.KeyPolicy) crypto.Signer {
		t.Helper()
		k, err := pki.GenerateCAKey(policy)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	var serial int64
	issue := func(k crypto.Signer, usage x509.KeyUsage, extended []x509.ExtKeyUsage, extra ...asn1.ObjectIdentifier) adapters.Request {
		t.Helper()
		serial++
		cert := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "acm.example.test"}, DNSNames: []string{"acm.example.test"},
			NotBefore: clk.Now().Add(-time.Hour), NotAfter: clk.Now().Add(time.Hour),
			KeyUsage: usage, ExtKeyUsage: extended, UnknownExtKeyUsage: extra,
		}
		der, err := x509.CreateCertificate(rand.Reader, cert, cert, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		leaf, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		private, err := pki.MarshalPKCS8(k)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(private.Zero)
		return adapters.Request{Fingerprint: pki.Fingerprint(leaf), Bundle: pki.Bundle{Leaf: leaf}, Key: private}
	}
	const sign = x509.KeyUsageDigitalSignature
	const encipher = x509.KeyUsageKeyEncipherment
	server := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	client := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	serverAndCode := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageCodeSigning}
	extra := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 54, 1, 2}
	ec := key(pki.ECDSAP256)
	base := issue(ec, sign, server)
	renewal := issue(key(pki.ECDSAP256), sign, server)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaLeaf := issue(rsaKey, sign, server)
	moreUsage := issue(ec, sign|x509.KeyUsageKeyAgreement, server)
	moreExtended := issue(ec, sign, serverAndCode)
	privateUsage := issue(ec, sign, server, extra)
	exceptions := issue(ec, sign|encipher, client)
	another := asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 311, 54, 1, 3}
	rsaBefore := issue(rsaKey, sign|encipher, serverAndCode, extra, another)
	rsaAfter := issue(rsaKey, sign|encipher, []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning, x509.ExtKeyUsageServerAuth}, another, extra)
	bind := func(r adapters.Request) adapters.Binding {
		return adapters.Binding{Kind: Kind, Params: map[string]string{ParamARN: d.Seed(r.Bundle.Leaf)}}
	}

	for _, tt := range []struct {
		name     string
		from, to adapters.Request
	}{
		{"key type", rsaLeaf, base},
		{"ECDSA curve", base, issue(key(pki.ECDSAP384), sign, server)},
		{"RSA size", rsaLeaf, issue(key(pki.RSA3072), sign, server)},
		{"RSA key encipherment", issue(rsaKey, sign|encipher, server), rsaLeaf},
		{"removed key usage", moreUsage, base},
		{"added key usage blocks restore", base, moreUsage},
		{"removed extended usage", moreExtended, base},
		{"added extended usage blocks restore", base, moreExtended},
		{"removed unknown usage", privateUsage, base},
		{"added unknown usage blocks restore", base, privateUsage},
		{"removed extensions", base, issue(ec, 0, nil)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			b := bind(tt.from)
			before, _, _, _ := d.Counts()
			plan, err := a.Plan(t.Context(), target, tt.to, []adapters.Binding{b})
			if remote.KindOf(err) != remote.Conflict || len(plan.Places) != 0 {
				t.Errorf("incompatible reimport produced %d planned places, error %v", len(plan.Places), err)
			}
			change := adapters.Change{From: tt.from.Fingerprint, To: tt.to.Fingerprint}
			err = a.Upload(t.Context(), target, b, change, tt.to)
			if remote.KindOf(err) != remote.Conflict || cause.Of(err).Code != cause.ACMRequestRefused {
				t.Errorf("incompatible reimport was not refused locally: %v", err)
			}
			if n, _, _, _ := d.Counts(); n != before {
				t.Error("incompatible reimport reached ImportCertificate")
			}
		})
	}

	t.Run("restore checks the requested direction", func(t *testing.T) {
		b := bind(base)
		before, _, _, _ := d.Counts()
		change := adapters.Change{From: base.Fingerprint, To: moreUsage.Fingerprint, Restoring: true}
		if err := a.Upload(t.Context(), target, b, change, moreUsage); err != nil {
			t.Fatal(err)
		}
		change.From, change.To = change.To, change.From
		if err := a.Upload(t.Context(), target, b, change, base); remote.KindOf(err) != remote.Conflict {
			t.Errorf("restore removed a required key usage: %v", err)
		}
		if n, _, _, _ := d.Counts(); n != before+1 {
			t.Errorf("restore attempts = %d, want 1", n-before)
		}
	})

	t.Run("RSA with reordered usages", func(t *testing.T) {
		b := bind(rsaBefore)
		if _, err := a.Plan(t.Context(), target, rsaAfter, []adapters.Binding{b}); err != nil {
			t.Fatal(err)
		}
		change := adapters.Change{From: rsaBefore.Fingerprint, To: rsaAfter.Fingerprint}
		if err := a.Upload(t.Context(), target, b, change, rsaAfter); err != nil {
			t.Fatal(err)
		}
		if pki.Fingerprint(d.Latest(b.Params[ParamARN])) != rsaAfter.Fingerprint {
			t.Error("compatible RSA replacement did not reach the original ARN")
		}
	})

	t.Run("rotated key and documented usage exceptions", func(t *testing.T) {
		b := bind(exceptions)
		before, _, _, _ := d.Counts()
		plan, err := a.Plan(t.Context(), target, renewal, []adapters.Binding{b})
		if err != nil || len(plan.Places) != 1 || plan.Places[0].ReplacesFingerprint != exceptions.Fingerprint {
			t.Fatalf("compatible reimport lost its rollback selection: %v", err)
		}
		change := adapters.Change{From: exceptions.Fingerprint, To: renewal.Fingerprint}
		for range 2 {
			if err := a.Upload(t.Context(), target, b, change, renewal); err != nil {
				t.Fatal(err)
			}
		}
		change.From, change.To, change.Restoring = change.To, change.From, true
		if err := a.Upload(t.Context(), target, b, change, exceptions); err != nil {
			t.Fatal(err)
		}
		if n, _, _, _ := d.Counts(); n != before+2 || pki.Fingerprint(d.Latest(b.Params[ParamARN])) != exceptions.Fingerprint {
			t.Error("expected one replacement and one restore at the same ARN")
		}
	})
}
