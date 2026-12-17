package workerchan

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

func TestPollUsesPlatformTrustAndCellRegistration(t *testing.T) {
	ctx := t.Context()
	platform, _, _ := newTestChannel(t)
	cell, clk, _ := newTestChannel(t)
	cell.CA = &internalca.Authority{DB: platform.DB, Clock: clk, Keys: platform.Keys, Audit: platform.Audit, Hosts: []string{"console.example.test"}}
	ca, _, err := cell.CA.Ensure(ctx, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	key, err := pki.GenerateKey(pki.ECDSAP256)
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key, []string{"worker.example.test"})
	if err != nil {
		t.Fatal(err)
	}
	const unregistered = "wrk_0000000000000000"
	cert, err := ca.IssueWorker(unregistered, csr, clk.Now())
	if err != nil {
		t.Fatal(err)
	}
	// Only the platform has a CA. Polling needs no signing key. A verified
	// leaf alone must still fail the cell's independent registration check.
	cell.CA.Keys = nil
	peer, err := cell.Authenticate(ctx, cert, "127.0.0.1")
	if !errors.Is(err, ErrAuth) || peer.id != unregistered {
		t.Fatalf("expected trust followed by registration refusal: %v", err)
	}
	cell.CA.DB = cell.DB
	if _, err := cell.Authenticate(ctx, cert, "127.0.0.1"); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("expected missing trust anchor: %v", err)
	}
}
