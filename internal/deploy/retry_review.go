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

// Older, unprefixed reviews resume a specific first-setup procedure.
const deliveryReviewPrefix = "delivery:"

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

func validatedBindingDigest(bindings []store.Binding, reviewed []string) string {
	expected := bindingReviews(bindings)
	reviewed = slices.Clone(reviewed)
	slices.Sort(reviewed)
	if len(expected) == 0 || !slices.Equal(expected, reviewed) {
		return ""
	}
	return reviewDigest(expected)
}

// PinDeliveryBindings carries the reviewed set into the existing plan checks.
// Only the digest of the server's own binding identities goes into the job.
func PinDeliveryBindings(params map[string]string, bindings []store.Binding, reviewed []string) bool {
	digest := validatedBindingDigest(bindings, reviewed)
	if digest == "" {
		return false
	}
	params[reviewedBindingsParam] = deliveryReviewPrefix + digest
	return true
}

// PinCredentialRetry preserves a saved plan or pins every displayed pairing
// until planning succeeds. Never relax a review that the original job required.
func PinCredentialRetry(ctx context.Context, tx *sql.Tx, job engine.Job, reviewed []string) error {
	places, err := store.ListDeploymentBindings(ctx, tx, job.SubjectID)
	if err != nil {
		return err
	}
	if len(places) > 0 {
		if reviewed != nil {
			return errors.New("the delivery already has a plan")
		}
		return nil
	}
	dep, err := store.GetDeployment(ctx, tx, job.SubjectID)
	if err != nil {
		return err
	}
	bindings, err := store.ListBindings(ctx, tx, dep.ConsumerID, dep.CertificateID)
	if err != nil {
		return err
	}
	if err := checkBindingReview(job.Params[reviewedBindingsParam], bindings); err != nil {
		return err
	}
	digest := validatedBindingDigest(bindings, reviewed)
	if digest == "" {
		return errors.New("the reviewed destinations changed")
	}
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`,
		"$."+reviewedBindingsParam, deliveryReviewPrefix+digest, job.ID)
	return err
}

// PinShownBindings keeps a continued delivery to the destinations that a person
// was shown, whatever stopped it. reviewed is empty when it already has a plan.
func PinShownBindings(ctx context.Context, tx *sql.Tx, job engine.Job, reviewed []string) error {
	if job.CauseCode == "binding_ldaps_store_empty" || job.CauseCode == cause.BindingReviewChanged {
		return PinRetryBindings(ctx, tx, job, reviewed)
	}
	return PinCredentialRetry(ctx, tx, job, reviewed)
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
	digest := validatedBindingDigest(bindings, reviewed)
	if digest == "" {
		return errors.New("review the current bindings on the consumer and retry the delivery with the complete list")
	}
	_, err = tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,?,?) WHERE id=?`,
		"$."+reviewedBindingsParam, digest, job.ID)
	return err
}

func checkBindingReview(review string, bindings []store.Binding) error {
	digest, delivery := strings.CutPrefix(review, deliveryReviewPrefix)
	if review != "" && digest != reviewDigest(bindingReviews(bindings)) {
		code := cause.BindingReviewChanged
		if delivery {
			code = cause.DeliveryReviewChanged
		}
		return &engine.Parked{Code: code, Reason: cause.Sentence(cause.Cause{Code: code}, false)}
	}
	return nil
}
