package deploy

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/keyuse"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const propagationPending = "verification_propagation_pending"

func requestVersion(v store.Version) (adapters.Request, error) {
	b, err := pki.ParseBundle([]byte(v.LeafPEM + v.ChainPEM))
	return adapters.Request{Fingerprint: v.Fingerprint, Bundle: b}, err
}

// NoRetainedRollback is shown before any write that lacks recoverable previous material.
const NoRetainedRollback = "VERNIMP cannot undo this one: it does not hold the certificate and private key that are there now."

// retainedFingerprint translates a target-native identifier to a local version
// only when a distinct, still valid SHA-256 fingerprint and key are retained.
func (d *Deployer) retainedFingerprint(ctx context.Context, a adapters.Adapter, versions []store.Version, name string) string {
	var fingerprint string
	for _, v := range versions {
		if v.ImportRestriction != "" || !d.Clock.Now().Before(v.NotAfter) {
			continue
		}
		req, err := requestVersion(v)
		if err != nil {
			continue
		}
		candidate, err := a.Stage(ctx, adapters.Target{}, req)
		if err != nil || candidate != name {
			continue
		}
		if fingerprint != "" && fingerprint != v.Fingerprint {
			return ""
		}
		secret, err := d.Keys.Get(keyuse.Here(ctx), d.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
		if err != nil {
			continue
		}
		key, err := pki.ParsePKCS8(secret)
		if err == nil && pki.KeyMatchesCertificate(key, req.Bundle.Leaf) == nil {
			fingerprint = v.Fingerprint
		}
	}
	return fingerprint
}

// atomicRollbackPlan uses the same existing per-place fingerprint that is
// persisted in the delivery, not the adapter's ability to write a prior PFX.
func (d *Deployer) atomicRollbackPlan(ctx context.Context, s subject, plan *adapters.Plan, versions []store.Version, bindingIDs map[string]string) map[string]string {
	acks := map[string]string{}
	notice := s.adapter.Manifest().Capabilities.LossyRollbackNotice
	for i := range plan.Places {
		p := &plan.Places[i]
		factory := p.Factory
		p.Factory = nil
		if slices.Contains(p.Current, plan.ObjectName) {
			continue
		}
		observed := p.ReplacesFingerprint
		p.ReplacesFingerprint = d.retainedFingerprint(ctx, s.adapter, versions, p.Replaces)
		if p.ReplacesFingerprint != "" {
			continue
		}
		if notice == "" {
			plan.Changes = append(plan.Changes, p.Key+": "+NoRetainedRollback)
			continue
		}
		if _, ok := s.adapter.(adapters.FactoryRollbackAdapter); ok && factory != nil {
			checked := checkedFactory(*factory)
			if checked != nil && d.Clock.Now().Before(checked.NotAfter) && checked.Selection != plan.ObjectName {
				p.Factory = checked
			}
		}
		p.LossyBaseline = &observed
		id := bindingIDs[p.Key]
		current := slices.Clone(p.Current)
		slices.Sort(current)
		// The receipt is bound to the exact place, certificate version and live
		// selection shown in preview, including its expected fallback.
		raw := store.JSONString([]any{s.conn.ID, s.consumer.ID, s.ver.ID, id, p.Key, current, p.Replaces, observed, p.Factory, notice})
		if !d.expiredVersion(versions, observed) {
			acks[id] = fmt.Sprintf("%x", sha256.Sum256([]byte(raw)))
		}
		plan.Changes = append(plan.Changes, p.Key+": "+notice)
	}
	return acks
}

// expiredVersion says whether the certificate in a place is an expired one from
// VERNIMP. Replacing it loses nothing, and an unattended renewal that comes late
// must not wait for a person while the expired certificate is served.
func (d *Deployer) expiredVersion(versions []store.Version, fingerprint string) bool {
	return fingerprint != "" && slices.ContainsFunc(versions, func(v store.Version) bool {
		return v.Fingerprint == fingerprint && !d.Clock.Now().Before(v.NotAfter)
	})
}

// checkedFactory derives the trust material from the actual certificate.
// Older plans without DER cannot authorize a management pin.
func checkedFactory(expected adapters.FactoryCertificate) *adapters.FactoryCertificate {
	cert, err := x509.ParseCertificate(expected.DER)
	if err != nil || expected.Selection == "" {
		return nil
	}
	fp, pin := pki.Fingerprint(cert), pki.SPKIFingerprint(cert)
	if (expected.Fingerprint != "" && expected.Fingerprint != fp) || (expected.SPKI != "" && expected.SPKI != pin) {
		return nil
	}
	return &adapters.FactoryCertificate{Selection: expected.Selection, Fingerprint: fp, SPKI: pin, NotAfter: cert.NotAfter.UTC(), DER: slices.Clone(cert.Raw)}
}

func bindingIDs(bindings []store.Binding) map[string]string {
	ids := make(map[string]string, len(bindings))
	for _, b := range bindings {
		ids[adapters.Binding{Kind: b.Kind, Params: b.Params}.Key()] = b.ID
	}
	return ids
}

func acknowledgementRequired(bindingID string) *engine.Parked {
	return &engine.Parked{
		Reason:   "The certificate used there now cannot be brought back, and nobody agreed to replace it.",
		Code:     cause.LossyRollbackAcknowledgementRequired,
		Evidence: map[string]any{"binding": bindingID},
	}
}

// AtomicRollbackNote describes the stored plan; restore still checks that the
// retained key exists and the certificate is valid at the time of rollback.
func AtomicRollbackNote(p store.DeploymentBinding, intended string) string {
	if p.Replaces == intended {
		return ""
	}
	if rollbackFactory(p) != nil {
		return "Rollback restores the device's factory certificate. The previous certificate and private key were unavailable."
	}
	if p.ReplacesFingerprint == "" {
		return NoRetainedRollback
	}
	return "VERNIMP retained the previous certificate and private key when it planned this change."
}

// atomicEndpoint is the endpoint as the adapter names it. The name asked for at
// an IP address is VERNIMP's own, the device knows only the address.
func atomicEndpoint(manifest adapters.Manifest, p store.DeploymentBinding) *adapters.Endpoint {
	if len(p.Endpoints) != 1 {
		return nil
	}
	e := p.Endpoints[0]
	if kind, _ := manifest.KindAt(p.Kind, p.Params); kind.EndpointFromTarget && net.ParseIP(e.Host) != nil {
		e.SNI = e.Host
	}
	return &adapters.Endpoint{Host: e.Host, Port: e.Port, SNI: e.SNI}
}

func checkAtomicEndpoints(manifest adapters.Manifest, places []store.DeploymentBinding, st adapters.State) error {
	for _, p := range places {
		kind, _ := manifest.KindAt(p.Kind, p.Params)
		if !kind.EndpointFromTarget {
			continue
		}
		ep := atomicEndpoint(manifest, p)
		if ep == nil || st.Endpoints[p.Key] != *ep {
			return cause.With(remote.Errorf(remote.Conflict, "the binding's external endpoint changed since planning"), "binding_endpoint_changed", map[string]any{"binding": p.Key})
		}
	}
	return nil
}

func (d *Deployer) recordAtomicPlace(ctx context.Context, s subject, t adapters.Target, req adapters.Request, p store.DeploymentBinding, st adapters.State) error {
	fp := st.Fingerprints[p.Key]
	if fp == "" {
		// Inferred from the native identifier matched by the caller.
		fp = s.ver.Fingerprint
	}
	if err := d.recordConfigured(ctx, s.dep.ID, []store.DeploymentBinding{p}, adapters.State{Fingerprints: map[string]string{p.Key: fp}}); err != nil {
		return err
	}
	// VERNIMP holds the key of what is there now. What a person agreed to lose is gone.
	if err := store.SetReplaced(ctx, d.DB.SQL(), p.BindingID, nil); err != nil {
		return err
	}
	if p.State == store.BindWriting {
		if observer, ok := s.adapter.(adapters.BindingEvidence); ok {
			// Take the sample before writing to the next binding. Otherwise a
			// sibling can look shared simply because we updated it as well.
			var before adapters.BindingEvidenceSnapshot
			raw, err := store.GetBindingEvidence(ctx, d.DB.SQL(), s.dep.ID)
			if err != nil || raw == "" || json.Unmarshal([]byte(raw), &before) != nil {
				before = adapters.BindingEvidenceSnapshot{Cause: "binding_inventory_unavailable"}
			}
			details := observer.ObserveRelatedBindings(ctx, t, adapters.Request{Bundle: req.Bundle, Fingerprint: req.Fingerprint}, selection(p), before)
			details["binding"], details["configuredObject"], details["versionFingerprint"] = p.Key, s.dep.ObjectName, s.ver.Fingerprint
			if err := d.Audit.Append(ctx, audit.Event{Actor: "system", Action: "deployment.binding_read_back", ObjectType: "deployment", ObjectID: s.dep.ID, Detail: details}); err != nil {
				return err
			}
		}
	}
	if _, applies := s.adapter.(adapters.AtomicApplyAdapter); applies || p.State == store.BindVerified || p.State == store.BindBound {
		return nil
	}
	return d.mark(ctx, []store.DeploymentBinding{p}, store.BindBound)
}

func (d *Deployer) reconcileAtomicBind(ctx context.Context, job engine.Job) (bool, error) {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return false, err
	}
	outcomes, err := d.uploadOutcomes(ctx, s, t, job, s.places, s.forward)
	if err != nil {
		return false, err
	}
	st, err := s.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(s.places))
	if err != nil {
		return false, err
	}
	if err := checkAtomicEndpoints(s.adapter.Manifest(), s.places, st); err != nil {
		return false, err
	}
	if err := s.checkVersions(st, s.places, false); err != nil {
		return false, err
	}
	unconfirmed, incomplete := false, false
	for _, p := range s.places {
		repair, err := d.chainRepairDue(ctx, s, job, p, req.Bundle, st)
		if err != nil {
			return false, err
		}
		if repair {
			// The write is still to come, or did not take effect.
			incomplete = true
			continue
		}
		if err := d.settleUpload(ctx, s, job, p, outcomes, st.Selects(p.Key, s.dep.ObjectName), store.BindPlanned,
			newManagementPin(p, pki.SPKIFingerprint(req.Bundle.Leaf), s.dep.ManagementPinBefore)); err != nil {
			return false, err
		}
		if st.Selects(p.Key, s.dep.ObjectName) {
			if err := d.recordAtomicPlace(ctx, s, t, req, p, st); err != nil {
				return false, err
			}
		} else if s.adapter.Manifest().Capabilities.EventuallyConsistentReadBack && p.State == store.BindWriting {
			unconfirmed = true
		}
	}
	if incomplete {
		return false, nil
	}
	if unconfirmed {
		return false, atomicUploadPending(s.adapter.Manifest().Capabilities.CanConfirmUploadNotApplied)
	}
	if s.adapter.Manifest().Capabilities.EventuallyConsistentReadBack {
		if err := d.Audit.CloseAlert(ctx, d.DB.SQL(), "job", job.ID, cause.PriorAtomicUploadUnresolved); err != nil {
			return false, err
		}
	}
	if len(s.places) == 0 || !allSelected(s.places, st, s.dep.ObjectName) {
		if observedSelections(s.adapter.Manifest().Capabilities, s.places, st, s.dep.ObjectName) {
			return false, incompleteSelection(s.places, st, s.dep.ObjectName)
		}
		return false, nil
	}
	if _, applies := s.adapter.(adapters.AtomicApplyAdapter); applies {
		return true, nil
	}
	return true, d.atomicBound(ctx, s)
}

func (d *Deployer) atomicBound(ctx context.Context, s subject) error {
	if s.dep.LastBind.IsZero() {
		if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) { dep.LastBind = d.Clock.Now() }); err != nil {
			return err
		}
	}
	return d.reached(ctx, s.dep.ID, "bound")
}

func (d *Deployer) atomicBind(ctx context.Context, job engine.Job) error {
	s, t, req, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	a, ok := s.adapter.(adapters.AtomicBindingAdapter)
	if !ok || s.dep.ObjectName == "" || len(s.places) == 0 {
		return remote.Errorf(remote.Terminal, "the atomic binding plan is missing")
	}
	if err := d.checkPriorAtomicWrite(ctx, s, selections(s.places), s.dep.ID, s.dep.ID); err != nil {
		return err
	}
	for _, p := range s.places {
		if err := checkChange(ctx, a, t, p, adapters.Change{From: p.Replaces, To: s.dep.ObjectName, Planned: p.Previous}); err != nil {
			return err
		}
	}
	// Validate the full set before the first upload. The per-place check
	// remains necessary if an external writer changes a later selection.
	lossy := slices.DeleteFunc(slices.Clone(s.places), func(p store.DeploymentBinding) bool { return p.LossyBaseline == nil })
	if len(lossy) > 0 {
		st, err := a.ReadBack(ctx, t, s.dep.ObjectName, selections(lossy))
		if err != nil {
			return err
		}
		if err := checkAtomicEndpoints(a.Manifest(), lossy, st); err != nil {
			return err
		}
		for _, p := range lossy {
			if err := checkLossyBaseline(p, s.dep.ObjectName, st); err != nil {
				return err
			}
		}
	}
	for _, p := range s.places {
		selection := selection(p)
		read := func() (adapters.State, error) {
			st, err := a.ReadBack(ctx, t, s.dep.ObjectName, []adapters.Binding{selection})
			if err != nil {
				return st, err
			}
			return st, checkAtomicEndpoints(a.Manifest(), []store.DeploymentBinding{p}, st)
		}
		st, err := read()
		if err != nil {
			return err
		}
		repair, err := d.chainRepairDue(ctx, s, job, p, req.Bundle, st)
		if err != nil {
			return err
		}
		if st.Selects(p.Key, s.dep.ObjectName) && !repair {
			if err := d.recordAtomicPlace(ctx, s, t, req, p, st); err != nil {
				return err
			}
			continue
		}
		if a.Manifest().Capabilities.EventuallyConsistentReadBack && p.State == store.BindWriting && !repair {
			// A temporary failure of the post-write read may have scheduled
			// Do directly. The persisted intent still bars another upload.
			return atomicUploadPending(a.Manifest().Capabilities.CanConfirmUploadNotApplied)
		}
		c := adapters.Change{From: p.Replaces, To: s.dep.ObjectName, Planned: p.Previous}
		if p.LossyBaseline != nil {
			c.FromFingerprint = *p.LossyBaseline
			if err := checkLossyBaseline(p, s.dep.ObjectName, st); err != nil {
				return err
			}
		}
		if repair {
			c.From, c.FromFingerprint, c.RepairChain = s.dep.ObjectName, "", true
		}
		if observer, ok := s.adapter.(adapters.BindingEvidence); ok {
			claimed, err := store.ClaimBindingEvidence(ctx, d.DB.SQL(), s.dep.ID)
			if err != nil {
				return err
			}
			if claimed {
				before := observer.CaptureBindingEvidence(ctx, t)
				if s.conn.Environment == "production" {
					var readErr error
					if before.Cause != "" {
						readErr = cause.With(remote.Errorf(remote.Retryable, "pre-upload inventory was incomplete"), before.Cause, nil)
					}
					if err := d.RecordFixedInventory(ctx, "system", s.conn.ID, adapters.Inventory{Places: before.Places}, readErr); err != nil {
						return err
					}
				}
				raw, err := json.Marshal(before)
				if err != nil {
					return err
				}
				if err := store.SetBindingEvidence(ctx, d.DB.SQL(), s.dep.ID, string(raw)); err != nil {
					return err
				}
			}
		}
		if err := d.protectSelection(ctx, s, p, st, req.Bundle.Leaf); err != nil {
			return err
		}
		req.Endpoint = atomicEndpoint(a.Manifest(), p)
		_, keepsOutcome := s.adapter.(adapters.UploadOutcomeAdapter)
		if err := func(req adapters.Request) error {
			var err error
			req.Key, err = d.Keys.Get(s.keyUse(ctx), d.DB.SQL(), s.ver.KeySecretID, s.ver.OrderID, keystore.PurposeCertificateKey)
			if errors.Is(err, keystore.ErrHeld) {
				return remote.New(remote.Terminal, "open certificate key", err)
			}
			if err != nil {
				return cause.With(remote.Errorf(remote.Terminal, "the version key could not be opened from the vault"), "version_key_unavailable", nil)
			}
			defer req.Key.Zero()
			if repair {
				// Before the intent: a place that is still planned starts over.
				if err := d.sendChainRepair(ctx, job, p); err != nil {
					return err
				}
			}
			if keepsOutcome {
				c.OperationID, err = d.beginUpload(ctx, job, p, store.BindWriting, a)
			} else {
				err = d.markAtomicUploadIntent(ctx, job, p, a.Manifest().Capabilities.CanConfirmUploadNotApplied)
			}
			if err != nil {
				return err
			}
			write := func(target adapters.Target) error {
				err := a.Upload(ctx, target, selection, c, req)
				if err != nil || !repair {
					return err
				}
				// The answer says that the target took the upload. The read-back can
				// fail or show an older chain, and a control channel reports every
				// write as unknown, so this is kept here.
				return d.acknowledgeChainRepair(ctx, job, p)
			}
			if p.ControlChannel {
				err = d.controlWrite(ctx, s.conn.ID, pki.SPKIFingerprint(req.Bundle.Leaf), write)
			} else {
				err = write(t)
			}
			if err != nil {
				// A refused first write is not a changed binding and cannot ask for
				// compensation. Preserve the intent if the outcome is not definitive.
				if remote.KindOf(err) != remote.Unknown && p.State == store.BindPlanned {
					if updateErr := d.mark(ctx, []store.DeploymentBinding{p}, store.BindPlanned); updateErr != nil {
						return updateErr
					}
				}
				if repair && remote.KindOf(err) != remote.Unknown && p.State == store.BindWriting {
					if updateErr := d.takeBackChainRepair(ctx, job, p); updateErr != nil {
						return updateErr
					}
				}
				if keepsOutcome {
					if endErr := d.refusedUpload(ctx, s, job, p, store.BindPlanned,
						newManagementPin(p, pki.SPKIFingerprint(req.Bundle.Leaf), s.dep.ManagementPinBefore), err); endErr != nil {
						return endErr
					}
				}
				return err
			}
			return nil
		}(req); err != nil {
			return err
		}
		st, err = read()
		if err != nil {
			return err
		}
		if !st.Selects(p.Key, s.dep.ObjectName) {
			if a.Manifest().Capabilities.EventuallyConsistentReadBack {
				return atomicUploadPending(a.Manifest().Capabilities.CanConfirmUploadNotApplied)
			}
			return unobservedUpload()
		}
		p.State = store.BindWriting
		if repair {
			if again, err := d.chainRepairDue(ctx, s, job, p, req.Bundle, st); err != nil {
				return err
			} else if again {
				return chainUnconfirmed() // not after an acknowledgement
			}
		}
		if err := d.recordAtomicPlace(ctx, s, t, req, p, st); err != nil {
			return err
		}
	}
	done, err := d.reconcileAtomicBind(ctx, job)
	if err != nil {
		return err
	}
	if !done {
		return unobservedUpload()
	}
	return nil
}

func checkChange(ctx context.Context, a adapters.Adapter, t adapters.Target, p store.DeploymentBinding, c adapters.Change) error {
	if checker, ok := a.(adapters.ChangeCheck); ok {
		return checker.CheckChange(ctx, t, selection(p), c)
	}
	return nil
}

// checkWrite asks a target that can refuse or postpone a change before the
// place is recorded as being written.
func checkWrite(ctx context.Context, a adapters.Adapter, t adapters.Target, p store.DeploymentBinding, c adapters.Change) error {
	if checker, ok := a.(adapters.WriteCheck); ok {
		return checker.CheckWrite(ctx, t, selection(p), c)
	}
	return nil
}

func checkLossyBaseline(p store.DeploymentBinding, intended string, st adapters.State) error {
	if st.Selects(p.Key, intended) {
		return nil
	}
	current := slices.Clone(st.Bindings[p.Key])
	before := slices.Clone(p.Previous)
	slices.Sort(current)
	slices.Sort(before)
	if !slices.Equal(current, before) || st.Fingerprints[p.Key] != *p.LossyBaseline {
		return acknowledgementRequired(p.BindingID)
	}
	return nil
}

func unobservedUpload() error {
	return cause.With(remote.Errorf(remote.Unknown, "the intended selection has not been read back after the upload"), "binding_upload_not_observed", nil)
}

func atomicUploadPending(canConfirm bool) error {
	return cause.With(remote.Errorf(remote.Unknown, "the target has not shown the intended selection; only read-back will be retried"),
		cause.BindingUploadReadBackPending, map[string]any{"canConfirmUploadNotApplied": canConfirm})
}

func (d *Deployer) verifyAtomic(ctx context.Context, job engine.Job) error {
	s, t, _, err := d.connected(ctx, job)
	if err != nil {
		return err
	}
	st, err := s.adapter.ReadBack(ctx, t, s.dep.ObjectName, selections(s.places))
	if err != nil {
		return err
	}
	if err := checkAtomicEndpoints(s.adapter.Manifest(), s.places, st); err != nil {
		return err
	}
	if err := s.checkVersions(st, s.places, false); err != nil {
		return err
	}
	if !allSelected(s.places, st, s.dep.ObjectName) {
		return remote.Errorf(remote.Conflict, "the target no longer reports the intended selection")
	}
	probed := slices.DeleteFunc(slices.Clone(s.places), func(p store.DeploymentBinding) bool {
		kind, _ := s.adapter.Manifest().KindAt(p.Kind, p.Params)
		return kind.ReadBackOnly || len(p.Endpoints) == 0
	})
	mismatch, err := d.observe(ctx, s, probed, "deploy", func(store.DeploymentBinding) string { return s.ver.Fingerprint })
	if err != nil {
		return err
	}
	if len(s.phase(true)) != 0 {
		at := s.address()
		res := d.probe(ctx, s, store.Endpoint{Host: s.conn.Host, Port: s.conn.Port}, s.ver.Fingerprint, adapters.BindingKind{}, nil)
		if !res.FingerprintMatch {
			mismatch = append(mismatch, problem{Endpoint: at, Served: res.ServedLeafFingerprint, Expected: s.ver.Fingerprint, Unobserved: res.Error})
		}
	}
	if len(mismatch) == 0 {
		if err := d.mark(ctx, probed, store.BindVerified); err != nil {
			return err
		}
		return d.conclude(ctx, s)
	}
	deadline := s.dep.LastBind.Add(s.adapter.Manifest().Capabilities.VerificationPropagationDelay)
	remaining := deadline.Sub(d.Clock.Now())
	if remaining <= 0 && s.adapter.Manifest().Capabilities.CompensateOnProbeMismatch {
		return &notServing{problems: mismatch, err: remote.Errorf(remote.Retryable, "a live endpoint did not present the selected certificate")}
	}
	why := (&notServing{problems: mismatch}).Cause()
	why.Evidence["propagationDeadline"] = deadline.UTC().Format(time.RFC3339)
	why.Evidence["waitingForPropagation"] = remaining > 0
	msg := "Bound in the target, not yet verified at the serving endpoint."
	if remaining > 0 {
		msg = "Bound in the target; waiting for the serving endpoint until " + deadline.UTC().Format(time.RFC3339) + "."
	}
	if err := d.update(ctx, s.dep.ID, func(dep *store.Deployment) {
		dep.LastError, dep.FailureCode, dep.FailureEvidence = msg, propagationPending, why.Evidence
	}); err != nil {
		return err
	}
	if remaining > 0 {
		return &engine.Wait{After: min(remaining, 15*time.Second), Reason: msg, Free: true}
	}
	// The target is configured, but the edge was not verified within its window.
	// Leave it bound, alert now, and do not compensate for propagation alone.
	return d.alert(ctx, s.consumer.ID, ConditionNotServing+s.cert.ID, texts(mismatch))
}

func (d *Deployer) restoreAtomic(ctx context.Context, s subject, t adapters.Target, a adapters.AtomicBindingAdapter, p store.DeploymentBinding, c adapters.Change) error {
	unavailable := func() error {
		return cause.With(remote.Errorf(remote.Terminal, "rollback needs the retained, still-valid version and its private key; the previous selection cannot be restored"), "rollback_version_key_unavailable", map[string]any{"binding": p.Key})
	}
	if p.Factory != nil {
		factory, ok := a.(adapters.FactoryRollbackAdapter)
		expected := rollbackFactory(p)
		if !ok || p.LossyBaseline == nil || expected == nil || !d.Clock.Now().Before(expected.NotAfter) {
			return unavailable()
		}
		return factory.RestoreFactory(ctx, t, selection(p), c, *expected)
	}
	if p.ReplacesFingerprint == "" {
		return unavailable()
	}
	versions, err := store.ListVersions(ctx, d.DB.SQL(), s.cert.ID)
	if err != nil {
		return err
	}
	for _, v := range versions {
		if v.Fingerprint != p.ReplacesFingerprint || !d.Clock.Now().Before(v.NotAfter) {
			continue
		}
		if v.ImportRestriction != "" {
			previous := s
			previous.ver, previous.places = v, []store.DeploymentBinding{p}
			if err := d.checkImportPlacement(ctx, previous); err != nil {
				return err
			}
		}
		req, err := requestVersion(v)
		if err != nil {
			return unavailable()
		}
		if name, err := a.Stage(ctx, t, req); err != nil || name != c.To {
			return unavailable()
		}
		req.Endpoint, req.Roots = atomicEndpoint(a.Manifest(), p), issuerRoots(s.ca)
		req.Key, err = d.Keys.Get(s.keyUse(ctx), d.DB.SQL(), v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
		if err != nil {
			return unavailable()
		}
		defer req.Key.Zero()
		c.Restoring, c.Planned = true, p.Previous
		return a.Upload(ctx, t, selection(p), c, req)
	}
	return unavailable()
}

func (d *Deployer) previewHosts(s subject) ([]string, error) {
	if s.adapter.Manifest().Capabilities.InProcess {
		return nil, nil // nothing outside this server is called
	}
	if fixed := s.adapter.Manifest().Connection; fixed != nil {
		return fixedHosts(s.conn, fixed)
	}
	return []string{s.address()}, nil
}

func (d *Deployer) waitForHost(ctx context.Context, s subject) error {
	hosts, err := d.previewHosts(s)
	if err != nil {
		return err
	}
	for _, host := range hosts {
		until, err := d.Pauses.PausedUntil(ctx, host)
		if err != nil {
			return err
		}
		if !until.IsZero() {
			return remote.Errorf(remote.RateLimited, "the target asked us to wait until %s", until.UTC().Format(time.RFC3339))
		}
	}
	return nil
}
