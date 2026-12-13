package azuredns

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestAzureConditionalWritePreservesValidEmptyStrings(t *testing.T) {
	var wrote atomic.Bool
	p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("ETag", `"v1"`)
			_, _ = w.Write([]byte(`{
				"etag":"v1","name":"_ACME-CHALLENGE","type":"Microsoft.Network/dnsZones/TXT",
				"properties":{"fqdn":"_Acme-Challenge.Example.Test.","TTL":2147483647,
					"metadata":{"owner":""},"TXTRecords":[{"value":["","foreign"]}]}
			}`))
			return
		}
		var set recordSet
		if r.Method != http.MethodPut || r.Header.Get("If-Match") != `"v1"` || json.NewDecoder(r.Body).Decode(&set) != nil {
			t.Error("expected a conditional PUT")
			w.WriteHeader(400)
			return
		}
		props := set.Properties
		if value, ok := props.Metadata["owner"]; !ok || value != "" || props.TTL != 2147483647 ||
			len(props.TXTRecords) != 2 || !slices.Equal(props.TXTRecords[0].Value, []string{"", "foreign"}) ||
			!slices.Equal(props.TXTRecords[1].Value, []string{"ours"}) {
			t.Error("changed unrelated data or omitted new value")
		}
		wrote.Store(true)
	})
	if err := p.Present(t.Context(), challenge, "ours"); err != nil || !wrote.Load() {
		t.Fatalf("present failed: %v", err)
	}
}

func TestAzureRejectsIncompleteOrMisdirectedTXTReads(t *testing.T) {
	for _, tt := range []struct {
		name, body string
	}{
		{"missing ttl", `{"etag":"v1","properties":{"TXTRecords":[]}}`},
		{"invalid ttl", `{"etag":"v1","properties":{"TTL":2147483648,"TXTRecords":[]}}`},
		{"missing records", `{"etag":"v1","properties":{"TTL":60}}`},
		{"null list", `{"etag":"v1","properties":{"TTL":60,"TXTRecords":null}}`},
		{"missing chunks", `{"etag":"v1","properties":{"TTL":60,"TXTRecords":[{}]}}`},
		{"null chunk", `{"etag":"v1","properties":{"TTL":60,"TXTRecords":[{"value":["foreign",null]}]}}`},
		{"null metadata value", `{"etag":"v1","properties":{"TTL":60,"TXTRecords":[],"metadata":{"owner":null}}}`},
		{"different owner", `{"etag":"v1","name":"_acme-challenge.a","properties":{"TTL":60,"TXTRecords":[]}}`},
		{"different type", `{"etag":"v1","type":"Microsoft.Network/dnsZones/A","properties":{"TTL":60,"TXTRecords":[]}}`},
		{"different zone", `{"etag":"v1","properties":{"TTL":60,"fqdn":"_acme-challenge.other.test.","TXTRecords":[]}}`},
		{"non-ASCII alias", `{"etag":"v1","properties":{"TTL":60,"fqdn":"_acme-challenge.example.teſt.","TXTRecords":[]}}`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("sent %s based on an unusable GET", r.Method)
					w.WriteHeader(400)
					return
				}
				_, _ = w.Write([]byte(tt.body))
			})
			for _, change := range []func(context.Context, string, string) error{p.Present, p.CleanUp} {
				err := change(t.Context(), challenge, "ours")
				if remote.KindOf(err) != remote.Retryable || cause.Of(err).Code != cause.DNSResponseInvalid {
					t.Errorf("expected a retryable invalid response, got %v", err)
				}
			}
		})
	}
}

func TestAzureRejectsConflictingRevisions(t *testing.T) {
	for _, tt := range []struct {
		name string
		tags []string
	}{
		{"newer header", []string{`"v2"`}},
		{"two headers", []string{`"v1"`, `"v2"`}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet {
					t.Errorf("used %s with mismatched revisions", r.Method)
					w.WriteHeader(400)
					return
				}
				for _, tag := range tt.tags {
					w.Header().Add("ETag", tag)
				}
				_, _ = w.Write([]byte(`{"etag":"v1","properties":{"TTL":300,"TXTRecords":[{"value":["ours"]}]}}`))
			})
			err := p.CleanUp(t.Context(), challenge, "ours")
			if remote.KindOf(err) != remote.Retryable || cause.Of(err).Code != cause.DNSResponseInvalid {
				t.Fatalf("conflicting revisions: %v", err)
			}
		})
	}
}

func TestAzureTXTTimeoutBeforeWrite(t *testing.T) {
	p := testProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("attempted %s after timeout", r.Method)
		}
		w.Header().Set("Retry-After", "15")
		w.WriteHeader(http.StatusRequestTimeout)
	})
	err := p.Present(t.Context(), challenge, "ours")
	if re, ok := remote.As(err); !ok || re.Kind != remote.Retryable || re.RetryAfter != 15*time.Second {
		t.Fatalf("read timeout: %v", err)
	}
}

func ownedChallenge() *recordSet {
	return &recordSet{ETag: "v1", Properties: properties{
		TTL: challengeTTL, Metadata: map[string]string{creatorKey: markerForTest("ours")},
		TXTRecords: []txtRecord{{Value: []string{"ours"}}},
	}}
}

func TestAzureThrottledDeletePreservesConcurrentEdits(t *testing.T) {
	arm := &ownershipARM{set: ownedChallenge()}
	handle := arm.handle(t)
	build := testProviderFactory(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			w.Header().Set("Retry-After", "25")
			w.WriteHeader(429)
			return
		}
		handle(w, r)
	})
	err := build().CleanUp(t.Context(), challenge, "ours")
	if re, ok := remote.As(err); !ok || re.Kind != remote.RateLimited || re.RetryAfter != 25*time.Second {
		t.Fatalf("throttled delete: %v", err)
	}
	// A second service edits the same record set during the pause.
	arm.mu.Lock()
	arm.set.ETag = "v2"
	arm.set.Properties.TTL = 300
	arm.set.Properties.Metadata["owner"] = "new"
	arm.set.Properties.TXTRecords = append(arm.set.Properties.TXTRecords, txtRecord{Value: []string{"foreign"}})
	arm.mu.Unlock()
	if err := build().CleanUp(t.Context(), challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	arm.mu.Lock()
	defer arm.mu.Unlock()
	props := arm.set.Properties
	if arm.revision != 1 || props.TTL != 300 || len(props.Metadata) != 1 || props.Metadata["owner"] != "new" ||
		len(props.TXTRecords) != 1 || !slices.Equal(props.TXTRecords[0].Value, []string{"foreign"}) {
		t.Error("cleanup lost a concurrent edit or left a challenge behind")
	}
}

func TestAzureUncertainWritesReconcileAfterRestart(t *testing.T) {
	for _, tt := range []struct {
		method string
		status int
	}{
		{http.MethodPut, 204},
		{http.MethodPut, 202},
		{http.MethodPut, 408},
		{http.MethodDelete, 201},
		{http.MethodDelete, 202},
		{http.MethodDelete, 503},
	} {
		t.Run(fmt.Sprintf("%s_%d", tt.method, tt.status), func(t *testing.T) {
			var writes atomic.Int32
			arm := &ownershipARM{}
			if tt.method == http.MethodDelete {
				arm.set = ownedChallenge()
			}
			handle := arm.handle(t)
			build := testProviderFactory(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodGet {
					handle(w, r)
					return
				}
				if r.Method != tt.method || writes.Add(1) != 1 {
					t.Errorf("unexpected %s", r.Method)
				}
				// Commit in ARM, then replace the response in transit.
				handle(httptest.NewRecorder(), r)
				w.Header().Set("Retry-After", "17")
				w.WriteHeader(tt.status)
			})
			change := func() error {
				p := build()
				if tt.method == http.MethodDelete {
					return p.CleanUp(t.Context(), challenge, "ours")
				}
				return p.Present(t.Context(), challenge, "ours")
			}
			err := change()
			if re, ok := remote.As(err); !ok || re.Kind != remote.Unknown || re.RetryAfter != 17*time.Second || cause.Of(err).Code != cause.DNSWriteUnknown {
				t.Errorf("expected an uncertain write with backoff, got %v", err)
			}
			if err := change(); err != nil || writes.Load() != 1 {
				t.Errorf("recovery errored or repeated the write: %v, %d writes", err, writes.Load())
			}
		})
	}
}
