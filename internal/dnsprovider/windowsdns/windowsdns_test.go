package windowsdns

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

func TestBoundToRejectsADifferentWorker(t *testing.T) {
	secret := vault.SecretString(`{"worker_host_id":"wrk_selected"}`)
	if !BoundTo(ID, secret, "wrk_selected") {
		t.Fatal("selected worker refused")
	}
	if BoundTo(ID, secret, "wrk_other") || BoundTo("other-dns", secret, "wrk_selected") {
		t.Fatal("profile accepted the wrong worker or DNS provider")
	}
}

func TestWindowsDNSDispatchAndDelay(t *testing.T) {
	var calls []workerchan.DNSRecord
	wantErr := errors.New("test lease outcome")
	d := Definition(func(_ context.Context, host string, r workerchan.DNSRecord) error {
		if host != "wrk_test" {
			t.Errorf("wrong worker %s", host)
		}
		calls = append(calls, r)
		return wantErr
	})
	for _, tt := range []struct {
		profile string
		delay   time.Duration
	}{
		{`{"worker_host_id":"wrk_test"}`, 60 * time.Second},
		{`{"worker_host_id":"wrk_test","replication_wait_seconds":"45"}`, 45 * time.Second},
		{`{"worker_host_id":"wrk_test","replication_wait_seconds":0}`, 0},
	} {
		p, err := d.New(vault.SecretString(tt.profile), dnsprovider.Env{Zones: []string{"example.test"}})
		if err != nil {
			t.Fatal(err)
		}
		if p.PropagationDelay() != tt.delay {
			t.Errorf("delay = %s, want %s", p.PropagationDelay(), tt.delay)
		}
	}
	p, err := d.New(vault.SecretString(`{"worker_host_id":"wrk_test"}`), dnsprovider.Env{Zones: []string{"example.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Present(t.Context(), "_acme-challenge.example.test.", "test"); !errors.Is(err, wantErr) {
		t.Fatalf("present: %v", err)
	}
	if err := p.CleanUp(t.Context(), "_acme-challenge.example.test.", "test"); !errors.Is(err, wantErr) {
		t.Fatalf("cleanup: %v", err)
	}
	if err := p.Present(t.Context(), "_acme-challenge.other.test.", "test"); err == nil || errors.Is(err, wantErr) {
		t.Fatalf("scope refusal: %v", err)
	}
	want := []workerchan.DNSRecord{
		{Zone: "example.test", Name: "_acme-challenge", Value: "test", Action: workerchan.DNSPresent},
		{Zone: "example.test", Name: "_acme-challenge", Value: "test", Action: workerchan.DNSRemove},
	}
	if !slices.Equal(calls, want) {
		t.Errorf("worker calls: %+v", calls)
	}
}
