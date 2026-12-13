package azuredns

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func TestCleanupKeepsSetWithAnotherChallengeMarker(t *testing.T) {
	other := markerForTest("another challenge")
	arm := &ownershipARM{set: &recordSet{ETag: "original", Properties: properties{
		TTL: challengeTTL, Metadata: map[string]string{creatorKey: other}, TXTRecords: []txtRecord{},
	}}}
	p := testProvider(t, arm.handle(t))
	if err := p.Present(t.Context(), challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	if err := p.CleanUp(t.Context(), challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	arm.mu.Lock()
	defer arm.mu.Unlock()
	if arm.set == nil || arm.set.Properties.TTL != challengeTTL || arm.set.Properties.Metadata[creatorKey] != other ||
		len(arm.set.Properties.TXTRecords) != 0 {
		t.Fatal("cleanup failed to preserve the empty set and its other challenge marker")
	}
}

func TestCleanupKeepsCreatedSetAfterOperatorEdit(t *testing.T) {
	for _, tt := range []struct {
		name     string
		ttl      uint32
		metadata map[string]string
	}{
		{name: "metadata", ttl: challengeTTL, metadata: map[string]string{"operator": "keep"}},
		{name: "ttl", ttl: 300},
	} {
		t.Run(tt.name, func(t *testing.T) {
			arm := &ownershipARM{}
			p := testProvider(t, arm.handle(t))
			if err := p.Present(t.Context(), challenge, "ours"); err != nil {
				t.Fatal(err)
			}
			arm.mu.Lock()
			arm.set.Properties.TTL = tt.ttl
			maps.Copy(arm.set.Properties.Metadata, tt.metadata)
			arm.set.ETag = "edited"
			arm.mu.Unlock()
			if err := p.CleanUp(t.Context(), challenge, "ours"); err != nil {
				t.Fatal(err)
			}
			arm.mu.Lock()
			defer arm.mu.Unlock()
			if arm.set == nil || arm.set.Properties.TTL != tt.ttl || len(arm.set.Properties.TXTRecords) != 0 {
				t.Fatal("cleanup failed to preserve the edited empty set")
			}
			got := maps.Clone(arm.set.Properties.Metadata)
			delete(got, creatorKey)
			if !maps.Equal(got, tt.metadata) {
				t.Error("cleanup changed operator metadata")
			}
		})
	}
}

func TestCreateMarkerIsBoundToTheSpecificChallenge(t *testing.T) {
	arm := &ownershipARM{}
	p := testProvider(t, arm.handle(t))
	if err := p.Present(t.Context(), challenge, "A"); err != nil {
		t.Fatal(err)
	}
	arm.mu.Lock()
	if arm.set.Properties.Metadata[creatorKey] != markerForTest("A") {
		t.Error("create marker was not bound to the initial challenge")
	}
	// Another tool replaces the TXT value without touching metadata.
	arm.set.Properties.TXTRecords = []txtRecord{{Value: []string{"B"}}}
	arm.set.ETag = "edited"
	arm.mu.Unlock()
	if err := p.CleanUp(t.Context(), challenge, "B"); err != nil {
		t.Fatal(err)
	}
	arm.mu.Lock()
	defer arm.mu.Unlock()
	if arm.set == nil || arm.set.Properties.Metadata[creatorKey] != markerForTest("A") {
		t.Error("cleanup treated a different challenge as the creator")
	}
}

func markerForTest(value string) string {
	digest := sha256.Sum256([]byte(value))
	return hex.EncodeToString(digest[:])
}

// ownershipARM enforces the conditional requests used for creation, cleanup and transfer.
type ownershipARM struct {
	mu       sync.Mutex
	set      *recordSet
	revision int
}

func (arm *ownershipARM) handle(t *testing.T) http.HandlerFunc {
	t.Helper()
	return func(w http.ResponseWriter, r *http.Request) {
		arm.mu.Lock()
		defer arm.mu.Unlock()
		if r.Method == http.MethodGet {
			switch {
			case strings.HasSuffix(r.URL.Path, "/dnsZones/"+testZone):
				w.WriteHeader(200)
			case arm.set == nil:
				w.WriteHeader(404)
			default:
				_ = json.NewEncoder(w).Encode(arm.set)
			}
			return
		}
		if arm.set == nil && (r.Method != http.MethodPut || r.Header.Get("If-None-Match") != "*") ||
			arm.set != nil && r.Header.Get("If-Match") != arm.set.ETag {
			t.Errorf("%s lacked its record-set precondition", r.Method)
			w.WriteHeader(412)
			return
		}
		switch r.Method {
		case http.MethodPut:
			var set recordSet
			if err := json.NewDecoder(r.Body).Decode(&set); err != nil {
				t.Error("could not read record-set intent")
				w.WriteHeader(400)
				return
			}
			arm.revision++
			set.ETag = strconv.Itoa(arm.revision)
			arm.set = &set
		case http.MethodDelete:
			arm.set = nil
		default:
			t.Errorf("unexpected ARM method %s", r.Method)
			w.WriteHeader(400)
		}
	}
}

func TestCleanupOfTwoChallengesRemovesCreatedSetInEitherOrder(t *testing.T) {
	for _, order := range [][2]string{{"A", "B"}, {"B", "A"}} {
		t.Run(strings.Join(order[:], "_then_"), func(t *testing.T) {
			arm := &ownershipARM{}
			p := testProvider(t, arm.handle(t)).(*provider)
			p.outstandingChallenges = func(_ context.Context, owner, removing string) ([]string, error) {
				if owner != challenge || removing != "A" {
					t.Error("ownership lookup did not identify the outgoing challenge")
				}
				return []string{"B"}, nil
			}
			for _, value := range []string{"A", "B"} {
				if err := p.Present(t.Context(), challenge, value); err != nil {
					t.Fatal(err)
				}
			}
			if err := p.CleanUp(t.Context(), challenge, order[0]); err != nil {
				t.Fatal(err)
			}
			arm.mu.Lock()
			if arm.set == nil || arm.set.Properties.Metadata[creatorKey] != markerForTest(order[1]) ||
				len(arm.set.Properties.TXTRecords) != 1 || !slices.Equal(arm.set.Properties.TXTRecords[0].Value, []string{order[1]}) {
				t.Error("cleanup did not leave the marker on the only outstanding challenge")
			}
			arm.mu.Unlock()
			if err := p.CleanUp(t.Context(), challenge, order[1]); err != nil {
				t.Fatal(err)
			}
			arm.mu.Lock()
			defer arm.mu.Unlock()
			if arm.set != nil {
				t.Error("cleanup left the set behind")
			}
		})
	}
}

func TestCreatorCleanupKeepsForeignValueAndDoesNotTransferMarker(t *testing.T) {
	arm := &ownershipARM{}
	p := testProvider(t, arm.handle(t)).(*provider)
	p.outstandingChallenges = func(context.Context, string, string) ([]string, error) {
		return []string{"already absent"}, nil
	}
	if err := p.Present(t.Context(), challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	arm.mu.Lock()
	arm.set.Properties.TXTRecords = append(arm.set.Properties.TXTRecords, txtRecord{Value: []string{"foreign"}})
	arm.set.ETag = "edited"
	arm.mu.Unlock()
	if err := p.CleanUp(t.Context(), challenge, "ours"); err != nil {
		t.Fatal(err)
	}
	arm.mu.Lock()
	defer arm.mu.Unlock()
	if arm.set == nil || len(arm.set.Properties.TXTRecords) != 1 || !slices.Equal(arm.set.Properties.TXTRecords[0].Value, []string{"foreign"}) {
		t.Fatal("cleanup changed the foreign TXT record")
	}
	if marker := arm.set.Properties.Metadata[creatorKey]; marker != "" && marker != markerForTest("ours") {
		t.Fatal("cleanup transferred the marker without journal evidence")
	}
}

func TestCreatorCleanupRetriesWithoutWritingIfJournalIsUnavailable(t *testing.T) {
	arm := &ownershipARM{}
	p := testProvider(t, arm.handle(t)).(*provider)
	p.outstandingChallenges = func(context.Context, string, string) ([]string, error) {
		return nil, errors.New("synthetic journal failure")
	}
	for _, value := range []string{"A", "B"} {
		if err := p.Present(t.Context(), challenge, value); err != nil {
			t.Fatal(err)
		}
	}
	if err := p.CleanUp(t.Context(), challenge, "A"); remote.KindOf(err) != remote.Retryable {
		t.Fatalf("cleanup returned %v, want a retryable journal failure", err)
	}
	arm.mu.Lock()
	defer arm.mu.Unlock()
	if arm.revision != 2 || arm.set == nil || arm.set.Properties.Metadata[creatorKey] != markerForTest("A") {
		t.Fatal("cleanup changed the record set without journal evidence")
	}
}
