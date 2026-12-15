package deploy

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const reviewedBindingsParam = "reviewed_bindings"

// BindingReview identifies one pairing as returned by the consumer read. Include
// the endpoint and selection configuration, but never transient probe results.
func BindingReview(b store.Binding) string {
	data, _ := json.Marshal([]any{b.ID, b.ConsumerID, b.ConnectionProfileID, b.CertificateID, b.Kind, b.Params, b.Endpoints})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func bindingReviews(bindings []store.Binding) []string {
	out := make([]string, len(bindings))
	for i, b := range bindings {
		out[i] = BindingReview(b)
	}
	slices.Sort(out)
	return out
}

func reviewDigest(reviews []string) string {
	// Each entry has already been checked against a server-generated digest.
	sum := sha256.Sum256([]byte(strings.Join(reviews, ",")))
	return hex.EncodeToString(sum[:])
}

// PinRetryBindings runs in the retry transaction, including for generic job
// retries. Before a plan exists, the worker would otherwise select whatever
// bindings happen to exist when it runs. The review conveys no authorization.
func PinRetryBindings(ctx context.Context, tx *sql.Tx, job engine.Job, reviewed []string) error {
	if job.CauseCode != "binding_ldaps_store_empty" && job.CauseCode != cause.BindingReviewChanged {
		if reviewed != nil {
			return errors.New("this delivery is no longer waiting for a binding review. Reopen it before retrying")
		}
		return nil
	}
	dep, err := store.GetDeployment(ctx, tx, job.Params[ParamDeployment])
	if err != nil {
		return err
	}
	consumer, err := store.GetConsumer(ctx, tx, dep.ConsumerID)
	if err != nil {
		return err
	}
	hostID, err := store.WorkerHostIDForConnection(ctx, tx, consumer.ConnectionProfileID)
	if err != nil {
		return err
	}
	host, err := workerchan.GetHost(ctx, tx, hostID)
	if err != nil {
		return err
	}
	if !host.SupportsBindingInitialization() {
		return errors.New("update the Windows agent on the host before checking LDAPS and resuming delivery")
	}
	places, err := store.ListDeploymentBindings(ctx, tx, dep.ID)
	if err != nil {
		return err
	}
	if len(places) != 0 {
		if reviewed != nil {
			return errors.New("the delivery already has a plan. Reopen it before retrying")
		}
		return nil
	}
	bindings, err := store.ListBindings(ctx, tx, dep.ConsumerID, dep.CertificateID)
	if err != nil {
		return err
	}
	expected := bindingReviews(bindings)
	reviewed = slices.Clone(reviewed)
	slices.Sort(reviewed)
	if len(expected) == 0 || !slices.Equal(expected, reviewed) {
		return errors.New("review the current bindings on the consumer and retry the delivery with the complete list")
	}
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`,
		"$."+reviewedBindingsParam, reviewDigest(expected), job.ID)
	return err
}

func checkBindingReview(review string, bindings []store.Binding) error {
	if review != "" && review != reviewDigest(bindingReviews(bindings)) {
		return &engine.Parked{Code: cause.BindingReviewChanged, Reason: cause.Sentence(cause.Cause{Code: cause.BindingReviewChanged}, false)}
	}
	return nil
}
