package lifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// selected reviews a selection from any CA and gives the items in its order.
func (f reissueFixture) selected(in CAReissueInput, only ...string) CAReissueReview {
	f.t.Helper()
	review, err := f.admin().ReviewCAReissue(f.t.Context(), "", in, only)
	f.must(err)
	return review
}

func (f reissueFixture) startSelected(in CAReissueInput, only ...string) CAReissueView {
	f.t.Helper()
	var choices []CAReissueChoice
	for _, i := range f.selected(in, only...).Items {
		if i.Blocker == "" {
			choices = append(choices, CAReissueChoice{i.CertificateID, i.Review})
		}
	}
	view, err := f.admin().StartCAReissue(f.confirmed(f.t.Context()), "", in, choices)
	f.must(err)
	return view
}

// items is the progress of a reissue by certificate.
func (f reissueFixture) items(id string) (CAReissueView, map[string]CAReissueProgress) {
	f.t.Helper()
	view, err := f.admin().CAReissueByID(f.t.Context(), id)
	f.must(err)
	out := map[string]CAReissueProgress{}
	for _, i := range view.Items {
		out[i.CertificateID] = i
	}
	return *view, out
}

func (f reissueFixture) ordering(id string) []string {
	f.t.Helper()
	_, items := f.items(id)
	var out []string
	for c, i := range items {
		if i.State == "ordering" {
			out = append(out, c)
		}
	}
	slices.Sort(out)
	return out
}

func TestReplaceSelectionReviewsEachCertificateAtItsOwnCA(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 3)
	ctx, q := t.Context(), f.db.SQL()
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "hand", Name: "By hand", Environment: store.EnvLab, Source: store.CASourceManual, Created: f.clk.Now()}))
	f.must(store.CreateCAProfile(ctx, q, store.CAProfile{ID: "broken", Name: "Broken CA", Environment: store.EnvLab, Status: "credential_rejected", Created: f.clk.Now()}))
	f.certificate(store.Certificate{ID: "other", CAProfileID: "next"})
	f.certificate(store.Certificate{ID: "signed", CAProfileID: "hand"})
	f.certificate(store.Certificate{ID: "stuck", CAProfileID: "broken"})
	f.exec(`UPDATE versions SET not_after_ms=not_after_ms-3600000 WHERE certificate_id='other'`)
	f.exec(`INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('v1_c2','fp_v1_c2',4,'revoked',0),
		('v1_c1','fp_v1_c1',4,'unknown',0),('v1_c0','fp_v1_c0',4,'rejected',0)`)

	review := f.selected(CAReissueInput{})
	got := map[string]CAReissueCandidate{}
	for _, i := range review.Items {
		got[i.CertificateID] = i
	}
	for id, want := range map[string]string{"c0": "", "c1": "", "c2": "", "other": "", "signed": "signed by hand", "stuck": "Broken CA cannot issue"} {
		if i := got[id]; (want == "") != (i.Blocker == "") || !strings.Contains(i.Blocker, want) {
			t.Errorf("%s: blocker %q, want %q", id, i.Blocker, want)
		}
	}
	// What was to be revoked is the most urgent, with what the CA said to it, then
	// what ends first.
	var first []string
	for _, i := range review.Items[:4] {
		first = append(first, i.CertificateID+":"+i.Revocation)
	}
	if want := []string{"c2:revoked", "c1:unknown", "c0:refused", "other:"}; !slices.Equal(first, want) {
		t.Errorf("the list starts with %q, want %q", first, want)
	}
	if got["other"].TargetID != "next" || got["c0"].TargetID != "ca" || got["other"].CAName != "Next CA" {
		t.Errorf("not every certificate stays at its CA: %+v", got["other"])
	}
	if some := f.selected(CAReissueInput{}, "c1", "other", "gone"); len(some.Items) != 2 {
		t.Errorf("%d certificates of a selection of two", len(some.Items))
	}

	if _, err := f.admin().ReviewCAReissue(ctx, "", CAReissueInput{TargetCAProfileID: "broken"}, nil); !errors.Is(err, ErrInvalid) {
		t.Errorf("a target that cannot issue: %v", err)
	}
	if _, err := f.admin().StartCAReissue(ctx, "", CAReissueInput{}, []CAReissueChoice{{"signed", got["signed"].Review}}); !errors.Is(err, ErrConflict) {
		t.Errorf("a certificate signed by hand was accepted: %v", err)
	}
}

// Each CA gets its own few orders, over all replacements, and a certificate
// waits in one of them only.
func TestReplaceSelectionPacesEachCA(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 5)
	for n := range 4 {
		f.certificate(store.Certificate{ID: fmt.Sprintf("n%d", n), CAProfileID: "next"})
	}
	first := f.startSelected(CAReissueInput{}, "c0", "c1", "c2", "c3", "n0")
	for _, i := range f.selected(CAReissueInput{}).Items {
		if waits := strings.Contains(i.Blocker, "another replacement"); waits != slices.Contains([]string{"c0", "c1", "c2", "c3", "n0"}, i.CertificateID) {
			t.Errorf("%s: %q", i.CertificateID, i.Blocker)
		}
	}
	second := f.startSelected(CAReissueInput{}, "c4", "n1", "n2", "n3")
	f.schedule()
	if got := f.ordering(first.ID); !slices.Equal(got, []string{"c0", "c1", "c2", "n0"}) {
		t.Fatalf("the first orders %v", got)
	}
	if got := f.ordering(second.ID); !slices.Equal(got, []string{"n1", "n2"}) {
		t.Fatalf("the second orders %v", got)
	}
	// What was ordered finishes after a stop, and its place is free again.
	f.must(f.admin().SetCAReissueState(t.Context(), first.ID, store.ReissueStopped))
	f.schedule()
	if got := f.ordering(second.ID); !slices.Equal(got, []string{"n1", "n2"}) {
		t.Fatalf("the stop gave the places of open orders away: %v", got)
	}
	f.finish("c0", engine.JobSucceeded)
	f.finish("n0", engine.JobSucceeded)
	f.schedule()
	if got := f.ordering(second.ID); !slices.Equal(got, []string{"c4", "n1", "n2", "n3"}) {
		t.Fatalf("the second orders %v", got)
	}
	view, items := f.items(first.ID)
	if view.State != "stopped" || items["c0"].State != "done" || items["c1"].State != "ordering" || items["c3"].State != "stopped" {
		t.Fatalf("after the stop: %s %+v", view.State, items)
	}
}

// A CA that fails holds up only its own certificates.
func TestReplaceSelectionHoldsOnlyTheFailingCA(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 8)
	ctx := t.Context()
	for n := range 5 {
		f.certificate(store.Certificate{ID: fmt.Sprintf("n%d", n), CAProfileID: "next"})
	}
	run := f.startSelected(CAReissueInput{})
	alert := func() string {
		t.Helper()
		open, err := store.OpenAlertMessages(ctx, f.db.SQL(), "ca_reissue", cause.CAReissueWaits)
		f.must(err)
		return open[run.ID]
	}
	f.schedule()
	for n := range 5 {
		f.finish(fmt.Sprintf("c%d", n), engine.JobFailed)
		f.schedule()
	}
	// Orders that were open when the fifth failed go on.
	if got := f.ordering(run.ID); !slices.Equal(got, []string{"c5", "c6", "n0", "n1", "n2"}) {
		t.Fatalf("ordering %v", got)
	}
	view, items := f.items(run.ID)
	if c := items["c7"]; view.State != "running" || c.State != "waiting" || c.Needs != "source" || !strings.Contains(c.Reason, "Lab CA") {
		t.Fatalf("%s: %+v", view.State, c)
	}
	if got := alert(); !strings.HasPrefix(got, "The replacement of selected certificates waits for an administrator.") || !strings.Contains(got, "orders keep failing") {
		t.Fatalf("alert %q", got)
	}
	f.finish("n0", engine.JobSucceeded)
	f.schedule()
	if _, items = f.items(run.ID); items["n3"].State != "ordering" {
		t.Fatalf("the other CA stopped too: %+v", items["n3"])
	}
	// Somebody checked the CA: the held ones are tried again.
	f.must(f.as("admin2", authz.Admin).RetryCAReissue(ctx, run.ID))
	f.schedule()
	if _, items = f.items(run.ID); items["c7"].State != "ordering" || alert() != "" {
		t.Fatalf("not tried again: %+v, alert %q", items["c7"], alert())
	}
}

// The failures at a CA are counted over all replacements, in the order in which
// the orders ended, for the CA that had them. It is then held for all of them,
// and one person lets all go on.
func TestReplaceFailuresCountForTheCAOfTheOrder(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 13)
	ctx := t.Context()
	f.certificate(store.Certificate{ID: "n0", CAProfileID: "next"})
	first := f.startSelected(CAReissueInput{}, "c0", "c1", "c2")
	second := f.startSelected(CAReissueInput{}, "c3", "c4", "c5", "c6", "c7", "c8", "c9", "n0")
	f.schedule()
	// The one that was chosen first ends last, and it succeeds.
	f.finish("c2", engine.JobFailed)
	f.finish("c1", engine.JobFailed)
	f.finish("c0", engine.JobSucceeded)
	f.schedule()
	for _, id := range []string{"c3", "c4", "c5"} {
		f.finish(id, engine.JobFailed)
	}
	f.schedule()
	if got := f.ordering(second.ID); !slices.Equal(got, []string{"c6", "c7", "c8", "n0"}) {
		t.Fatalf("three failures in a row, ordering %v", got)
	}
	f.finish("c6", engine.JobFailed)
	f.finish("c7", engine.JobFailed)
	// They stay failures of the CA that had them.
	f.exec(`UPDATE certificates SET ca_profile_id='next' WHERE id IN ('c3','c4','c5','c6','c7')`)
	third := f.startSelected(CAReissueInput{}, "c10", "c11", "c12")
	f.schedule()
	held := func(id, certificate string) bool {
		t.Helper()
		view, items := f.items(id)
		return view.State == "running" && items[certificate].Needs == "source" && strings.Contains(items[certificate].Reason, "at Lab CA: 5 failed in a row")
	}
	if !held(second.ID, "c9") || !held(third.ID, "c10") {
		t.Fatalf("a CA with five failures in a row goes on: %v, %v", f.ordering(second.ID), f.ordering(third.ID))
	}
	f.must(f.admin().RetryCAReissue(ctx, third.ID))
	f.schedule()
	if held(second.ID, "c9") || held(third.ID, "c10") {
		t.Fatal("trying again in one replacement does not let the others go on")
	}
	// What failed before is over with the replacements it belonged to.
	for _, id := range f.ordering(second.ID) {
		f.finish(id, engine.JobFailed)
	}
	f.schedule()
	for _, id := range append(f.ordering(second.ID), f.ordering(third.ID)...) {
		f.finish(id, engine.JobFailed)
	}
	f.schedule()
	for _, id := range []string{first.ID, second.ID, third.ID} {
		if view, _ := f.items(id); view.State != "finished" {
			t.Fatalf("a replacement without a waiting certificate is %s", view.State)
		}
	}
	if failures, err := store.ReissueFailures(ctx, f.db.SQL(), "ca"); err != nil || failures < reissueFailures {
		t.Fatalf("%v, %v", failures, err)
	}
	fresh := f.startSelected(CAReissueInput{}, "c0")
	f.schedule()
	if got := f.ordering(fresh.ID); len(got) != 1 {
		t.Fatalf("a new replacement is held by earlier ones: %v", got)
	}
}

func TestReplaceAnEmptySelectionIsNone(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 2)
	for _, ca := range []string{"", "ca"} {
		for _, c := range []struct {
			only []string
			want int
		}{{nil, 2}, {[]string{}, 0}, {[]string{"c1"}, 1}} {
			review, err := f.admin().ReviewCAReissue(t.Context(), ca, CAReissueInput{}, c.only)
			if err != nil || len(review.Items) != c.want {
				t.Errorf("%q %#v: %d certificates, want %d, %v", ca, c.only, len(review.Items), c.want, err)
			}
		}
	}
}

// A broken or retired CA is a reason to move away from it.
func TestReplaceMovesAwayFromABrokenCA(t *testing.T) {
	t.Parallel()
	for name, broken := range map[string]string{"credential refused": `status='credential_rejected'`, "retired": `retired_ms=1`} {
		f := caReissue(t, 1)
		f.exec(`UPDATE ca_profiles SET ` + broken + ` WHERE id='ca'`)
		if _, err := f.admin().ReviewCAReissue(t.Context(), "ca", CAReissueInput{TargetCAProfileID: "ca"}, nil); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrConflict) {
			t.Errorf("%s: the same CA: %v", name, err)
		}
		if items := f.review(CAReissueInput{TargetCAProfileID: "next"}); items["c0"].Blocker != "" || items["c0"].TargetID != "next" {
			t.Errorf("%s: %+v", name, items["c0"])
		}
	}
}

// The list and the page of a replacement count each certificate once and alike.
func TestReplaceCountsAreTheSameEverywhere(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 6)
	ctx := t.Context()
	run := f.startSelected(CAReissueInput{})
	f.schedule()
	f.finish("c0", engine.JobSucceeded)
	f.finish("c1", engine.JobFailed)
	f.exec(`UPDATE certificates SET names='["other.lab.example.test"]' WHERE id='c3'`)
	f.exec(`UPDATE certificates SET paused=1 WHERE id='c4'`)
	f.schedule()
	check := func(when string, want CAReissueCounts) {
		t.Helper()
		view, _ := f.items(run.ID)
		list, err := f.admin().CAReissues(ctx)
		f.must(err)
		if view.Counts != want || len(list) != 1 || list[0].Counts != want {
			t.Fatalf("%s: the page says %+v, the list %+v, want %+v", when, view.Counts, list, want)
		}
	}
	check("under way", CAReissueCounts{Total: 6, Done: 1, Needs: 2, Left: 1, Running: 2})
	f.exec(`UPDATE certificates SET paused=0,names='["again.lab.example.test"]' WHERE id='c4'`)
	f.finish("c2", engine.JobSucceeded)
	f.finish("c5", engine.JobSucceeded)
	f.schedule()
	f.schedule()
	check("all ordered", CAReissueCounts{Total: 6, Done: 3, Needs: 1, Left: 2})
}

// leaf is a certificate for these names. Only one with an authority key can be
// named as the one that an order replaces.
func (f reissueFixture) leaf(authority bool, names ...string) string {
	f.t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.must(err)
	template := &x509.Certificate{SerialNumber: big.NewInt(77), DNSNames: names, NotBefore: f.clk.Now(), NotAfter: f.clk.Now().Add(time.Hour)}
	if authority {
		template.AuthorityKeyId = []byte{1, 2, 3}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	f.must(err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestReplaceSaysWhatCountsAgainstTheLimits(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 0)
	ctx, q := t.Context(), f.db.SQL()
	const directory, account = "https://acme-v02.api.letsencrypt.org/directory", "https://acme.example.test/account/1"
	for _, ca := range []store.CAProfile{{ID: "public", Source: store.CASourceACME, DirectoryURL: directory, AccountURL: account},
		{ID: "same-account", Source: store.CASourceACME, DirectoryURL: directory, AccountURL: account},
		{ID: "second-account", Source: store.CASourceACME, DirectoryURL: directory, AccountURL: "https://acme.example.test/account/2"},
		{ID: "no-account", Source: store.CASourceACME, DirectoryURL: directory},
		{ID: "unknown", Source: store.CASourceACME, DirectoryURL: "https://acme.example.test/directory", AccountURL: account}} {
		ca.Name, ca.Environment, ca.Created = ca.ID, store.EnvLab, f.clk.Now()
		f.must(store.CreateCAProfile(ctx, q, ca))
	}
	issued := func(id, ca, orderedBy string, authority bool, names ...string) {
		t.Helper()
		f.certificate(store.Certificate{ID: id, CAProfileID: ca, Names: names})
		f.exec(`UPDATE versions SET leaf_pem=?,ca_profile_id=? WHERE certificate_id=?`, f.leaf(authority, names...), ca, id)
		if orderedBy != "" {
			f.exec(`INSERT INTO acme_orders(id,certificate_id,job_id,ca_profile_id,state,key_secret_id,created_ms,updated_ms,directory_url,account_url)
				SELECT order_id,certificate_id,'j',ca_profile_id,'valid','key',0,0,(SELECT directory_url FROM ca_profiles WHERE id=ca_profile_id),? FROM versions WHERE certificate_id=?`, orderedBy, id)
		}
	}
	issued("named", "public", account, true, "a.lab.example.test")
	issued("other-account", "public", "https://acme.example.test/account/0", true, "b.lab.example.test")
	issued("no-authority", "public", account, false, "c.lab.example.test")
	issued("imported", "public", "", true, "d.lab.example.test")
	issued("same-names", "public", "", true, "D.lab.example.test", "b.lab.example.test")
	issued("elsewhere", "unknown", account, true, "e.lab.example.test")
	f.certificate(store.Certificate{ID: "moved", Names: []string{"B.lab.example.test"}})

	of := func(in CAReissueInput) map[string]CAReissueLimit {
		t.Helper()
		out := map[string]CAReissueLimit{}
		for _, i := range f.selected(in).Items {
			if i.Blocker != "" {
				t.Fatalf("%s: %s", i.CertificateID, i.Blocker)
			}
			out[i.CertificateID] = i.Limit
		}
		return out
	}
	limit := func(counts string, again bool, domains ...string) CAReissueLimit {
		return CAReissueLimit{Counts: counts, Again: again, Domains: append([]string{}, domains...)}
	}
	for id, want := range map[string]CAReissueLimit{"named": limit("no", false), "other-account": limit("yes", true, "example.test"),
		"no-authority": limit("yes", true, "example.test"), "imported": limit("yes", false, "example.test"), "elsewhere": limit("unknown", false)} {
		if got := of(CAReissueInput{})[id]; !reflect.DeepEqual(got, want) {
			t.Errorf("%s at its CA: %+v, want %+v", id, got, want)
		}
	}
	moved := of(CAReissueInput{TargetCAProfileID: "public"})
	// The CA issued exactly this name before, to another certificate.
	if got := moved["moved"]; !reflect.DeepEqual(got, limit("yes", true, "example.test")) {
		t.Errorf("moved: %+v", got)
	}
	if got := moved["elsewhere"]; !reflect.DeepEqual(got, limit("yes", false, "example.test")) {
		t.Errorf("elsewhere, moved: %+v", got)
	}

	// The CA counts by directory and account. A move to another profile with the
	// same account still names the replaced certificate, one to another account not.
	if got := of(CAReissueInput{TargetCAProfileID: "same-account"})["named"]; !reflect.DeepEqual(got, limit("no", false)) {
		t.Errorf("moved within the account: %+v", got)
	}
	if got := of(CAReissueInput{TargetCAProfileID: "second-account"})["named"]; !reflect.DeepEqual(got, limit("yes", true, "example.test")) {
		t.Errorf("moved to another account: %+v", got)
	}
	issued("a-same", "same-account", "", true, "f.lab.example.test")
	issued("a-second", "second-account", "", true, "g.lab.example.test")
	issued("a-none", "no-account", "", true, "h.lab.example.test")
	limits := f.selected(CAReissueInput{}).Limits
	public, same, second, none := limits["public"], limits["same-account"], limits["second-account"], limits["no-account"]
	if public == nil || same == nil || second == nil || none == nil || limits["unknown"] != nil {
		t.Fatalf("limits: %+v", limits)
	}
	if public.Directory == "" || same.Directory != public.Directory || second.Directory != public.Directory || none.Directory != public.Directory {
		t.Errorf("one directory: %q %q %q %q", public.Directory, same.Directory, second.Directory, none.Directory)
	}
	if public.Account == "" || same.Account != public.Account || second.Account == public.Account || none.Account != "no-account" || second.Account == none.Account {
		t.Errorf("accounts: %q %q %q %q", public.Account, same.Account, second.Account, none.Account)
	}
}

func TestLimitDomains(t *testing.T) {
	t.Parallel()
	got := limitDomains([]string{"*.Shop.example.co.uk", "example.co.uk", "co.uk", "192.0.2.7", "2001:db8:1:2:3::4", "2001:DB8:1:2::9", "a.example.test"})
	if want := []string{"192.0.2.7", "2001:db8:1:2::/64", "co.uk", "example.co.uk", "example.test"}; !slices.Equal(got, want) {
		t.Fatalf("%q, want %q", got, want)
	}
}

func TestReplaceSelectionSaysWhenSystemsTakeIt(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 2)
	now := f.clk.Now()
	start := now.UTC().Add(3 * time.Hour)
	window := fmt.Sprintf(`{"deliveryWindow":{"days":"daily","startUtc":%q,"endUtc":%q}}`, start.Format("15:04"), start.Add(time.Hour).Format("15:04"))
	f.exec(`UPDATE consumers SET config=? WHERE id=(SELECT id FROM consumers ORDER BY id LIMIT 1)`, window)
	var system, connection string
	f.must(f.db.SQL().QueryRow(`SELECT id,connection_profile_id FROM consumers ORDER BY id LIMIT 1`).Scan(&system, &connection))
	f.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('place',?,?,'c0','k','{}','[]',0)`, system, connection)

	review := f.selected(CAReissueInput{}, "c0")
	when, waits := review.Systems[system].Opens["c0"]
	if !waits || when.Sub(now) > 3*time.Hour || when.Sub(now) < 2*time.Hour {
		t.Fatalf("the window opens at %v, now is %v", when, now)
	}
	run := f.startSelected(CAReissueInput{}, "c0")
	f.schedule()
	f.finish("c0", engine.JobSucceeded)
	_, items := f.items(run.ID)
	if c := items["c0"]; c.State != "delivering" || c.OpensAt == nil || !c.OpensAt.Equal(when) || c.Needs != "" {
		t.Fatalf("waiting for the window: %+v", c)
	}
	f.exec(`UPDATE consumers SET paused=1 WHERE id=?`, system)
	if _, items = f.items(run.ID); items["c0"].Needs != "delivery" || !strings.Contains(items["c0"].Reason, "is paused") {
		t.Fatalf("a paused system: %+v", items["c0"])
	}
}

// A renewal in the meantime replaces a certificate only once its systems have it.
func TestReplaceCountsARenewalOnlyWhenItIsDelivered(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	f.bind("c0")
	run := f.startSelected(CAReissueInput{})
	f.exec(`UPDATE consumers SET paused=1`)
	f.version("scheduled", "c0", f.clk.Now(), 200*24*time.Hour)
	f.schedule()
	f.schedule()
	check := func(when, state, group, reason string) {
		t.Helper()
		view, items := f.items(run.ID)
		list, err := f.admin().CAReissues(t.Context())
		f.must(err)
		i := items["c0"]
		if view.State != store.ReissueFinished || i.State != state || i.Group != group || !strings.Contains(i.Reason, reason) || (list[0].Counts.Done == 1) != (group == "done") || list[0].Counts != view.Counts {
			t.Fatalf("%s: %s, %+v, %+v", when, view.State, i, list[0].Counts)
		}
	}
	check("a paused system still has the old one", "delivering", "needs", "is paused")
	f.exec(`UPDATE consumers SET paused=0`)
	check("the scheduler starts it", "delivering", "running", "")
	f.delivered("scheduled", "c0", deploy.StateRunning, "", false)
	check("under way", "delivering", "running", "")
	f.exec(`UPDATE deployments SET state=?`, deploy.StateSucceeded)
	check("no check saw it", "delivering", "needs", "Nothing proves the new certificate on 1 place")
	f.exec(`DELETE FROM deployment_bindings`)
	f.exec(`DELETE FROM deployments`)
	f.delivered("scheduled", "c0", deploy.StateSucceeded, "", true)
	check("seen", "renewed", "done", "renewed after the review")
}

// Delivering stands only while something goes on by itself.
func TestReplaceNeverDeliversForEver(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		then   func(reissueFixture)
		reason string // empty while it goes on
	}{
		"about to start": {func(reissueFixture) {}, ""},
		"under way":      {func(f reissueFixture) { f.delivered("v2_c0", "c0", deploy.StateRunning, "", false) }, ""},
		"rolled back by a person": {func(f reissueFixture) {
			f.delivered("v2_c0", "c0", deploy.StateRolledBack, cause.RolledBackByAdmin, true)
		}, "Nothing proves"},
		"delivered, never checked":  {func(f reissueFixture) { f.delivered("v2_c0", "c0", deploy.StateSucceeded, "", false) }, "Nothing proves"},
		"a person starts the first": {func(f reissueFixture) { f.exec(`UPDATE bindings SET first_delivery='hold'`) }, "does not start by itself"},
		"the certificate is paused": {func(f reissueFixture) { f.exec(`UPDATE certificates SET paused=1`) }, "does not start by itself"},
		"no approval covers it": {func(f reissueFixture) {
			f.exec(`UPDATE certificates SET environment='production',renew_before_days=1`)
			f.must(f.s.Schedule(f.t.Context()))
		}, "does not start by itself"},
		"nothing started it": {func(f reissueFixture) { f.clk.Advance(setupStartTime + time.Second) }, "does not start by itself"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := caReissue(t, 1)
			f.bind("c0")
			run := f.startSelected(CAReissueInput{})
			f.schedule()
			f.finish("c0", engine.JobSucceeded)
			tc.then(f)
			view, items := f.items(run.ID)
			i, want := items["c0"], CAReissueCounts{Total: 1, Running: 1}
			if tc.reason != "" {
				want = CAReissueCounts{Total: 1, Needs: 1}
			}
			if i.State != "delivering" || (i.Needs == "delivery") != (tc.reason != "") || !strings.Contains(i.Reason, tc.reason) || view.Counts != want {
				t.Fatalf("%+v, %+v", i, view.Counts)
			}
		})
	}
}

// The old certificates show what is recorded about them once they are replaced.
// A requested revocation shows at any time.
func TestReplaceShowsTheOldCertificates(t *testing.T) {
	t.Parallel()
	want := []string{"valid", "revoked", "unknown", "rejected", "not_sent", "ended", "ended", "deleted"}
	f := caReissue(t, len(want)+2)
	run := f.startSelected(CAReissueInput{})
	for range 3 {
		f.schedule()
		for _, id := range f.ordering(run.ID) {
			if id != "c8" {
				f.finish(id, engine.JobSucceeded)
			}
		}
	}
	f.exec(`INSERT INTO acme_revocations(version_id,fingerprint,reason,state,requested_ms) VALUES('v1_c1','fp_v1_c1',4,'revoked',0),
		('v1_c2','fp_v1_c2',4,'unknown',0),('v1_c3','fp_v1_c3',4,'rejected',0),('v1_c4','fp_v1_c4',4,'not_sent',0),('v1_c6','fp_v1_c6',4,'rejected',0),('v1_c9','fp_v1_c9',4,'unknown',0)`)
	f.exec(`UPDATE versions SET not_after_ms=? WHERE id IN ('v1_c5','v1_c6')`, store.Ms(f.clk.Now()))
	f.exec(`DELETE FROM versions WHERE id='v1_c7'`)
	view, err := f.as("viewer", authz.Viewer).CAReissueByID(t.Context(), run.ID)
	f.must(err)
	for _, i := range view.Items {
		n := int(i.CertificateID[1] - '0')
		if n == len(want)+1 {
			if i.Group == "done" || i.Old == nil || i.Old.State != "unknown" {
				t.Errorf("%s is not replaced yet, but its revocation was requested: %s, %+v", i.CertificateID, i.State, i.Old)
			}
			continue
		}
		if n == len(want) {
			if i.State != "ordering" || i.Old != nil {
				t.Errorf("%s is not replaced yet: %s, %+v", i.CertificateID, i.State, i.Old)
			}
			continue
		}
		if i.Old == nil || i.Old.State != want[n] || i.Old.VersionID != "v1_"+i.CertificateID || (i.Old.NotAfter == nil) != (want[n] == "deleted") {
			t.Errorf("%s: %+v, want %s", i.CertificateID, i.Old, want[n])
		} else if i.Old.Revocable || i.Old.UnpublishedCAID != "" {
			t.Errorf("%s: VERNIMP did not issue it: %+v", i.CertificateID, i.Old)
		}
	}
}

func TestReplacementsAreReadByViewersOnly(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 1)
	run := f.startSelected(CAReissueInput{})
	ctx, viewer := t.Context(), f.as("viewer", authz.Viewer)
	list, err := viewer.CAReissues(ctx)
	f.must(err)
	if len(list) != 1 || list[0].Counts != (CAReissueCounts{Total: 1, Waiting: 1}) {
		t.Fatalf("a viewer sees %+v", list)
	}
	if _, err := viewer.CAReissueByID(ctx, run.ID); err != nil {
		t.Fatal(err)
	}
	// Members of a team see only what is theirs, and a replacement spans teams.
	limited := authz.WithReadScope(ctx, authz.Scope{Teams: []store.TeamGrant{{TeamID: "team", Access: "manage"}}})
	if list, err = viewer.CAReissues(limited); err != nil || len(list) != 0 {
		t.Fatalf("a member of a team sees %+v, %v", list, err)
	}
	if _, err := viewer.CAReissueByID(limited, run.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a member of a team: %v", err)
	}
	for name, err := range map[string]error{
		"review": func() error { _, err := viewer.ReviewCAReissue(ctx, "", CAReissueInput{}, nil); return err }(),
		"start":  func() error { _, err := viewer.StartCAReissue(ctx, "", CAReissueInput{}, nil); return err }(),
		"stop":   viewer.SetCAReissueState(ctx, run.ID, store.ReissueStopped),
		"retry":  viewer.RetryCAReissue(ctx, run.ID),
	} {
		if !errors.Is(err, authz.ErrRole) {
			t.Errorf("%s by a viewer: %v", name, err)
		}
	}
}

// Two certificates on one system can wait for different windows. Each says when
// it can go out, by the rule that decides it, so that leaving one out leaves out
// its time.
func TestReplaceSelectionSaysWhenEachCertificateGoesOut(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 3)
	now := f.clk.Now().UTC()
	var system, connection string
	f.must(f.db.SQL().QueryRow(`SELECT id,connection_profile_id FROM consumers ORDER BY id LIMIT 1`).Scan(&system, &connection))
	start := now.Add(3 * time.Hour)
	closing := fmt.Sprintf(`{"days":"daily","startUtc":%q,"endUtc":%q}`, now.Add(-2*time.Hour).Format("15:04"), now.Add(time.Minute).Format("15:04"))
	for id, own := range map[string]string{"c0": "", "c1": fmt.Sprintf(`{"days":"daily","startUtc":%q,"endUtc":%q}`, start.Format("15:04"), start.Add(time.Hour).Format("15:04")), "c2": closing} {
		f.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('place-'||?3,?1,?2,?3,'k-'||?3,'{}','[]',0)`, system, connection, id)
		if own != "" {
			f.exec(`INSERT INTO delivery_windows VALUES(?,?,?)`, system, id, own)
		}
	}
	review := f.selected(CAReissueInput{}, "c0", "c1", "c2").Systems[system]
	at := review.Opens
	if _, waits := at["c0"]; waits || at["c1"].Before(now.Add(2*time.Hour)) || at["c1"].After(now.Add(4*time.Hour)) || at["c2"].Before(now.Add(20*time.Hour)) {
		t.Fatalf("at %v: %v", now, at)
	}
	// The field that scripts read since 0.1.49 keeps its one time: the last one.
	if review.OpensAt == nil || !review.OpensAt.Equal(at["c2"]) {
		t.Fatalf("the system says %v, want %v", review.OpensAt, at["c2"])
	}
	if one := f.selected(CAReissueInput{}, "c0").Systems[system]; one.OpensAt != nil || len(one.Opens) != 0 {
		t.Fatalf("nothing waits: %+v", one)
	}
}

// A window that never opens until somebody corrects it is neither a time nor
// "at once". It is said for each certificate, and paused systems as well.
func TestReplaceSelectionNamesWhatNoWindowLetsThrough(t *testing.T) {
	t.Parallel()
	f := caReissue(t, 3)
	var system, connection string
	f.must(f.db.SQL().QueryRow(`SELECT id,connection_profile_id FROM consumers ORDER BY id LIMIT 1`).Scan(&system, &connection))
	for _, id := range []string{"c0", "c1", "c2"} {
		f.exec(`INSERT INTO bindings(id,consumer_id,connection_profile_id,certificate_id,kind,params,endpoints,created_ms) VALUES('place-'||?3,?1,?2,?3,'k-'||?3,'{}','[]',0)`, system, connection, id)
	}
	blocked := func() []string {
		t.Helper()
		got := f.selected(CAReissueInput{}, "c0", "c1", "c2").Systems[system]
		if got.OpensAt != nil || len(got.Opens) != 0 {
			t.Fatalf("a time for a window that never opens: %+v", got)
		}
		return got.Blocked
	}
	if got := blocked(); got == nil || len(got) != 0 {
		t.Fatalf("nothing is wrong: %#v", got)
	}
	f.exec(`INSERT INTO delivery_windows VALUES(?,'c1','{')`, system)
	if got := blocked(); !slices.Equal(got, []string{"c1"}) {
		t.Fatalf("the own window of c1: %v", got)
	}
	f.exec(`UPDATE consumers SET config='{"deliveryWindow":{"days":"daily","startUtc":"10:00","endUtc":"10:01"}}' WHERE id=?`, system)
	f.exec(`DELETE FROM delivery_windows`)
	f.exec(`INSERT INTO delivery_windows VALUES(?,'c1','{"days":"off"}')`, system)
	if got := blocked(); !slices.Equal(got, []string{"c0", "c2"}) {
		t.Fatalf("the window of the system: %v", got)
	}
}
