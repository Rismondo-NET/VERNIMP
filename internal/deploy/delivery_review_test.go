package deploy

import (
	"errors"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

func TestReviewedDeliveryStopsBeforePlanningChangedBindings(t *testing.T) {
	t.Parallel()
	bindings := []store.Binding{
		{ID: "a", ConsumerID: "c", ConnectionProfileID: "p", CertificateID: "cert", Kind: "service"},
		{ID: "b", ConsumerID: "c", ConnectionProfileID: "p", CertificateID: "cert", Kind: "service", Endpoints: []store.Endpoint{{Host: "before.test", Port: 443}}},
	}
	tokens := bindingReviews(bindings)
	params := map[string]string{}
	if !PinDeliveryBindings(params, bindings, tokens) {
		t.Fatal("valid review rejected")
	}
	review := params[reviewedBindingsParam]
	if err := checkBindingReview(review, bindings); err != nil {
		t.Fatal(err)
	}
	bindings[1].Endpoints[0].Host = "after.test"
	for _, tc := range []struct{ review, code string }{
		{review, cause.DeliveryReviewChanged},
		{reviewDigest(tokens), cause.BindingReviewChanged},
	} {
		var parked *engine.Parked
		if err := checkBindingReview(tc.review, bindings); !errors.As(err, &parked) || parked.Code != tc.code {
			t.Fatalf("expected %s, got %v", tc.code, err)
		}
	}
}
