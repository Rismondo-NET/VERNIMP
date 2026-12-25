package lifecycle

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/dnscheck"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// DNSTestStep is one step of a DNS profile test.
type DNSTestStep struct {
	Name   string
	OK     bool
	Detail string
}

// DNSTestResult is what a DNS profile test did, step by step.
type DNSTestResult struct {
	Zone           string
	Record         string
	OK             bool
	Steps          []DNSTestStep
	CleanupPending bool
	value          string // unique public test value, also links the two audit events
	writeConflict  string // stable cause only, never provider text
}

// doTestDNSProfile writes one TXT record under _acme-challenge of a zone of the
// profile, looks for it where it can, and removes it, reporting each step. The
// record's value says what it is for. For a production profile it is a
// production action: it needs a single-use approval naming the profile, spent
// before the first call.
//
// The record's name and value are in the audit row that says the test started,
// before anything is written, so that a record a crash or a lost answer leaves
// behind can be found and removed by hand. The removal runs on a context that
// ignores the cancellation of the request, with a bound of its own: a client
// that goes away does not leave the record behind.
func (s *Service) doTestDNSProfile(ctx context.Context, actor, id, zone string) (DNSTestResult, error) {
	ctx = remote.TrackCredentials(ctx)
	var out DNSTestResult
	p, err := store.GetDNSProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return out, err
	}
	if err := refuseRetired(p.Name, p.Retired); err != nil {
		return out, err
	}
	if d, err := s.DNS.Lookup(p.Provider); err == nil && d.JournaledOnly {
		return out, conflictf("Test this DNS profile by issuing a certificate against a test CA. The worker needs an issuance job to write the record.")
	}
	if zone == "" {
		zone = p.Zones[0]
	}
	if d, err := s.DNS.Lookup(p.Provider); err == nil && d.Challenge != "" {
		return s.testName(ctx, actor, p, d.Challenge, zone)
	}
	zone = strings.TrimSuffix(zone, ".")
	if !slices.ContainsFunc(p.Zones, func(z string) bool { return dnsprovider.EqualDNSName(z, zone) }) {
		return out, invalid("%q is not a zone of this profile (zones: %s)", zone, strings.Join(p.Zones, ", "))
	}
	zone = strings.ToLower(zone)
	if p.Status == store.StatusCredentialRejected {
		return out, conflictf("the credential of this profile was rejected; replace it before testing")
	}
	var raw [13]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return out, err
	}
	// 17 + 26 characters: as long as the value of a DNS-01 challenge, which is the
	// only length some providers (acme-dns) accept.
	value := "vernimp-dns-test-" + hex.EncodeToString(raw[:])
	out.value = value
	record := "_acme-challenge." + zone + "."
	// A provider that answers only through a CNAME of its own writes at the name
	// the CNAME points to; the test says so, and checks the CNAME.
	prov, provErr := s.Issuer.Provider(ctx, p)
	writeAt := record
	var delegating dnsprovider.Delegating
	haveChallenge := false
	if provErr == nil {
		if until, err := s.Issuer.DNSPausedUntil(ctx, prov); err != nil {
			return out, err
		} else if !until.IsZero() {
			return out, conflictf("DNS provider paused. Retry after %s. No test was started.", until.UTC().Format(dnsRetryTime))
		}
		if d, ok := prov.(dnsprovider.Delegating); ok {
			delegating = d
			if ch, found := d.TestChallenge(zone); found {
				haveChallenge, record = true, ch
				if target, ok := d.DelegationTarget(ch); ok {
					writeAt = target
				}
			}
		}
	}
	if haveChallenge {
		release, err := s.Issuer.ReserveDelegatedDNS(ctx, "", writeAt, record)
		if err != nil {
			var wait *engine.Wait
			if errors.As(err, &wait) {
				return out, conflictf("%s", wait.Reason)
			}
			return out, err
		}
		defer release()
	}
	// The approval is spent before anything is sent, with the audit row that says
	// a test was started and which record it will write.
	scope := approval.Scope{Action: approval.ActionDNSTest, DNSProfiles: []string{p.ID}}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.GetDNSProfile(ctx, tx, p.ID)
		if err != nil {
			return err
		}
		if !slices.Equal(current.Zones, p.Zones) {
			return conflictf("the zones changed before the test started. Refresh DNS providers and choose a zone again")
		}
		if current.CredentialSecretID != p.CredentialSecretID || current.Status == store.StatusCredentialRejected {
			return conflictf("the DNS credential changed or was refused before the test started. Refresh the profile and check the credential")
		}
		if _, err := s.Approvals.Admit(ctx, tx, scope, actor, "dns_profile:"+p.ID); err != nil {
			return err
		}
		detail := map[string]any{"zone": zone, "record": strings.TrimSuffix(writeAt, "."), "value": value, "cleanupPending": true}
		if marked, ok := prov.(dnsprovider.MarkedTest); ok {
			detail["marker"] = marked.TestMarker(writeAt, value)
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "dns_profile.test.started", ObjectType: "dns_profile", ObjectID: p.ID, Detail: detail})
	})
	if err != nil {
		return out, err
	}
	out.Zone, out.Record = zone, strings.TrimSuffix(record, ".")
	step := func(name string, ok bool, detail string) {
		out.Steps = append(out.Steps, DNSTestStep{Name: name, OK: ok, Detail: detail})
	}
	if provErr != nil {
		step("connect", false, errText(provErr))
		return s.finishDNSTest(ctx, actor, p, out), nil
	}
	step("connect", true, "the provider was configured from the stored credential")
	if delegating != nil {
		if !haveChallenge {
			step("check CNAME", false, "the credential has no acme-dns account for "+zone+" or a name below it; add the account of a name in this zone")
			return s.finishDNSTest(ctx, actor, p, out), nil
		}
		s.checkDelegation(ctx, record, writeAt, step)
	}
	if err := prov.Present(ctx, writeAt, value); err != nil {
		step("create record", false, s.dnsTestFailure(ctx, p, err))
		if remote.KindOf(err) == remote.Conflict {
			out.writeConflict = cause.Of(err).Code
		}
		// Only an uncertain write needs reconciliation. When the provider
		// asked us to wait, preserve the exact owner and value for recovery.
		if remote.KindOf(err) == remote.Unknown {
			if r, ok := prov.(dnsprovider.Retaining); ok {
				step("remove record", true, "not removed: "+r.Retains())
			} else if e, ok := remote.As(err); ok && e.RetryAfter > 0 {
				out.CleanupPending = true
				step("remove record", false, "Cleanup deferred. "+checkTestRecord(prov, writeAt, value))
			} else {
				out.CleanupPending = !s.cleanUp(ctx, p, prov, writeAt, value, step, false)
			}
		}
	} else {
		step("create record", true, "a TXT record with a test value was written at "+strings.TrimSuffix(writeAt, "."))
		s.lookFor(ctx, prov, p, writeAt, value, step)
		out.CleanupPending = !s.cleanUp(ctx, p, prov, writeAt, value, step, true)
	}
	return s.finishDNSTest(ctx, actor, p, out), nil
}

// testName checks that a name of the profile leads to the validation listener.
// Nothing outside this server is changed, so it needs no approval.
func (s *Service) testName(ctx context.Context, actor string, p store.DNSProfile, method, name string) (DNSTestResult, error) {
	name = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if !namepolicy.ValidDNSName(name) || dnsplan.ZoneOf(name, p.Zones) == "" {
		return DNSTestResult{}, invalid("enter a host name that this profile covers (%s)", strings.Join(p.Zones, ", "))
	}
	step := DNSTestStep{Name: "reach name", OK: true, Detail: "a test answer was found under " + name}
	outcome := audit.OutcomeOK
	if err := s.Issuer.ReachName(ctx, p, name); err != nil {
		var wait *engine.Wait
		if errors.As(err, &wait) {
			return DNSTestResult{}, conflictf("%s", wait.Reason)
		}
		step.OK, step.Detail, outcome = false, errText(err), audit.OutcomeFailed
	}
	return DNSTestResult{Zone: name, Record: name, OK: step.OK, Steps: []DNSTestStep{step}},
		s.Audit.Append(context.WithoutCancel(ctx), audit.Event{Actor: actor, Action: "dns_profile.name.checked", ObjectType: "dns_profile", ObjectID: p.ID,
			Outcome: outcome, Detail: map[string]any{"name": name, "method": method}})
}

func checkTestRecord(prov dnsprovider.Provider, record, value string) string {
	if marked, ok := prov.(dnsprovider.MarkedTest); ok {
		return "Wait for pending changes to settle. Check " + strings.TrimSuffix(record, ".") + " for the test value " + value + " and marker " + marked.TestMarker(record, value) + ". Verify ownership before removing anything."
	}
	return "Check " + strings.TrimSuffix(record, ".") + " and remove only the TXT value " + value + " if it is still present."
}

// cleanUpLimit bounds the removal of a test record.
const cleanUpLimit = 30 * time.Second

// cleanUp removes the test record on a context that survives the cancellation of
// the request, with a bound of its own.
func (s *Service) cleanUp(request context.Context, p store.DNSProfile, prov dnsprovider.Provider, record, value string, step func(string, bool, string), confirmed bool) bool {
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(request), cleanUpLimit)
	defer cancel()
	remove := prov.CleanUp
	// A successful submission can still be pending. No CA validated a
	// profile test, so require the ownership evidence on the cleanup read.
	if marked, ok := prov.(dnsprovider.MarkedTest); ok {
		remove = marked.CleanUpUnconfirmed
	}
	err := remove(ctx, record, value)
	switch {
	case err != nil:
		step("remove record", false, s.dnsTestFailure(ctx, p, err)+". "+checkTestRecord(prov, record, value))
	case confirmed:
		if r, ok := prov.(dnsprovider.Retaining); ok {
			step("remove record", true, "not removed: "+r.Retains())
		} else {
			step("remove record", true, "the test record was removed")
		}
	}
	return err == nil
}

func errText(err error) string {
	var e *remote.Error
	if errors.As(err, &e) {
		return e.Error()
	}
	return err.Error()
}

const dnsRetryTime = "2 Jan 2006 15:04:05 UTC"

// dnsTestFailure records the same credential and host holds as issuance,
// even if the caller stopped waiting while the provider was responding.
func (s *Service) dnsTestFailure(ctx context.Context, p store.DNSProfile, failure error) string {
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), cleanUpLimit)
	defer cancel()
	if e, ok := remote.As(failure); ok && e.Kind == remote.Unauthorized {
		if err := s.Issuer.RejectDNSCredential(ctx, p, e); err != nil {
			s.Log.Warn("could not mark a DNS profile whose credential was refused", "profile", p.ID, "error", err.Error())
		}
	}
	if until, err := s.Issuer.PauseDNS(ctx, failure); err != nil {
		s.Log.Warn("could not save the DNS provider pause", "profile", p.ID, "error", err.Error())
		return "The provider limited requests. Could not record the retry time"
	} else if !until.IsZero() {
		return "The provider asked VERNIMP to wait. Retry after " + until.UTC().Format(dnsRetryTime)
	}
	return errText(failure)
}

// lookFor asks the authoritative servers once whether the record is served, and
// says what issuance does where it cannot be looked for.
func (s *Service) lookFor(ctx context.Context, prov dnsprovider.Provider, p store.DNSProfile, record, value string, step func(string, bool, string)) {
	mode, servers, note := s.Issuer.Authoritative(ctx, prov, p, record)
	if mode != dnscheck.ModeDelay {
		res := s.Resolver.Visible(ctx, servers, record, value)
		switch {
		case res.Served:
			step("look for record", true, "every name server of the zone that could be asked serves it ("+mode+")")
			return
		case !res.CouldNotCheck:
			step("look for record", false, "not served yet ("+strings.Join(res.Detail, "; ")+"); issuance waits for this, up to ten minutes")
			return
		}
		note = "none of the name servers could be asked: " + strings.Join(res.Detail, "; ")
	}
	delay := 60 * time.Second
	if pol, err := store.GetPolicy(ctx, s.DB.SQL()); err == nil && pol.DNSFixedDelay > 0 {
		delay = pol.DNSFixedDelay
	}
	step("look for record", true, "not checked: "+note+"; issuance waits the fixed delay of "+delay.String()+" instead")
}

func (s *Service) finishDNSTest(ctx context.Context, actor string, p store.DNSProfile, out DNSTestResult) DNSTestResult {
	out.OK = true
	for _, st := range out.Steps {
		if !st.OK && (st.Name == "connect" || st.Name == "check CNAME" || st.Name == "create record" || st.Name == "remove record") {
			out.OK = false
		}
	}
	// Cleanup can outlive the browser request. Record its result with the
	// same snapshot that decides whether the test still applies.
	ctx, cancel := clock.WithTimeout(context.WithoutCancel(ctx), cleanUpLimit)
	defer cancel()
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		current, err := store.GetDNSProfile(ctx, tx, p.ID)
		if err != nil {
			return err
		}
		if current.CredentialSecretID != p.CredentialSecretID {
			out.OK = false
			out.Steps = append(out.Steps, DNSTestStep{Name: "check credential", Detail: "The credential changed during the test. Run the test again to check the new credential."})
		}
		outcome := audit.OutcomeOK
		if !out.OK {
			outcome = audit.OutcomeFailed
		}
		detail := map[string]any{"zone": out.Zone, "steps": len(out.Steps), "value": out.value, "cleanupPending": out.CleanupPending}
		if out.writeConflict != "" {
			detail["writeConflict"] = out.writeConflict
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "dns_profile.test.finished", ObjectType: "dns_profile", ObjectID: p.ID, Outcome: outcome, Detail: detail})
	})
	if err != nil {
		out.OK = false
		out.Steps = append(out.Steps, DNSTestStep{Name: "record result", Detail: "The test result could not be saved. Check the record in History. Profile changes stay blocked until the interrupted test is investigated."})
		s.Log.Warn("could not audit a DNS profile test", "profile", p.ID, "error", err.Error())
	}
	return out
}

// checkDelegation looks at the CNAME a provider that answers only through one
// needs: at challenge, pointing to target. A missing or wrong record is reported
// with the record the operator has to create. It does not stop the test: the
// credential can be tried without the CNAME.
func (s *Service) checkDelegation(ctx context.Context, challenge, target string, step func(string, bool, string)) {
	name, to := strings.TrimSuffix(challenge, "."), strings.TrimSuffix(target, ".")
	if !s.Resolver.Configured() {
		step("check CNAME", true, "not checked: no DNS resolver is configured. The record that has to exist is "+name+" CNAME "+to)
		return
	}
	got, found, err := s.Resolver.CNAME(ctx, challenge)
	switch {
	case err != nil:
		step("check CNAME", false, "could not look at "+name+": "+errText(err)+". The record that has to exist is "+name+" CNAME "+to)
	case !found:
		step("check CNAME", false, "there is no CNAME at "+name+": create the DNS record "+name+" CNAME "+to)
	case !dnsprovider.EqualDNSName(strings.TrimSuffix(got, "."), to):
		step("check CNAME", false, "the CNAME at "+name+" leads to "+strings.TrimSuffix(got, ".")+": change the DNS record to "+name+" CNAME "+to)
	default:
		step("check CNAME", true, name+" is a CNAME to "+to)
	}
}
