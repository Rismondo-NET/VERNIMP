package e2e_test

import (
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/testutil/pebbletest"
)

func TestRenewalExplicitOverrideAndTooLongFallback(t *testing.T) {
	w := newWorld(t)
	w.configure(options{noBinding: true})
	c := w.admin()
	for _, days := range []int{59, 90} {
		w.certID = id(w, c.must(201, "POST", "/api/v1/certificates", map[string]any{"name": "override " + strconv.Itoa(days),
			"names": []string{"override.example.test"}, "caProfileId": w.caID, "dnsProfileId": w.dnsID,
			"environment": "lab", "keyPolicy": "ecdsa-p256", "renewBeforeDays": days}))
		w.issue()
		w.drive()
		v := renewalVersion(w)
		at, view := renewalAt(w)
		source, want := "override", v.NotAfter.Add(-time.Duration(days)*renewalDay)
		if days == 90 {
			source, want = "fraction", v.NotBefore.Add(v.NotAfter.Sub(v.NotBefore)*2/3)
		}
		if !at.Equal(want) || view["renewalSource"] != source || view["renewalOverrideDoesNotFit"] != (days == 90) {
			t.Fatalf("override %d: got %v, want %s by %s", days, view, want, source)
		}
	}
	if n := w.ca.Requests(pebbletest.PathRenewalInfo); n != 0 {
		t.Fatalf("an explicit override caused %d ARI reads", n)
	}
}

func TestRenewalDraftDNSPlanMatchesSavedAndSharesRateLimit(t *testing.T) {
	w := newWorld(t)
	w.app.API.Limits.AnonymousBurst = 2
	// The handler initialises the limiters lazily on the first request.
	w.configure(options{noBinding: true})
	before := w.get("/api/v1/certificates")
	get := "/api/v1/certificates/" + w.certID + "/dns-plan"
	post := "/api/v1/dns-plan"
	input := map[string]any{"names": []string{"*.LAB.EXAMPLE.TEST.", "lab.example.test"}, "dnsProfileIds": []string{w.dnsID}}
	w.user("viewer").must(403, "POST", post, input)
	operator := w.user("operator")
	saved := operator.must(200, "GET", get, nil)
	draft := operator.must(200, "POST", post, input)
	for _, field := range []string{"cnamesChecked", "domains", "problem"} {
		if !reflect.DeepEqual(draft[field], saved[field]) {
			t.Fatalf("draft DNS plan field %s differs from saved: %v vs %v", field, draft[field], saved[field])
		}
	}
	if draft["problem"] != "" || len(objects(draft["domains"])) != 1 {
		t.Fatalf("draft DNS plan did not cover both names: %v", draft)
	}
	if len(objects(saved["caa"])) != 0 || saved["caaCheckedAt"] != nil || len(objects(draft["caa"])) != 2 || draft["caaCheckedAt"] != nil {
		t.Fatalf("expected live CAA results for the draft and no saved evidence yet: %v vs %v", draft, saved)
	}
	operator.must(429, "POST", post, input)
	w.clk.Advance(time.Second)
	outside := operator.must(200, "POST", post, map[string]any{"names": []string{"other.invalid"}, "dnsProfileIds": []string{w.dnsID}})
	if outside["problem"] == "" || !reflect.DeepEqual(before, w.get("/api/v1/certificates")) {
		t.Fatalf("the uncovered plan did not report a problem or wrote state: %v", outside)
	}
}
