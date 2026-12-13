package dnsplan

import (
	"context"
	"errors"
	"strings"
	"testing"
)

type cnames struct {
	to  map[string]string
	err error
	off bool
}

func (c cnames) Configured() bool { return !c.off }
func (c cnames) CNAME(_ context.Context, name string) (string, bool, error) {
	if c.err != nil {
		return "", false, c.err
	}
	if t, ok := c.to[name]; ok {
		return t, true, nil
	}
	return name, false, nil
}

var profiles = []Profile{
	{ID: "a", Name: "main", Zones: []string{"example.com"}},
	{ID: "b", Name: "delegated", Zones: []string{"acme.example.net"}},
}

func TestNonASCIIIsNeverFoldedIntoAZone(t *testing.T) {
	if ZoneOf("K.example.com.", []string{"example.com"}) != "" || ZoneOf("k.example.com.", []string{"K.example.com"}) != "" {
		t.Error("non-ASCII owner or zone matched")
	}
	c := cnames{to: map[string]string{"_acme-challenge.example.com.": "K.acme.example.net."}}
	for _, n := range []string{"example.com", "K.example.com"} {
		if plan, err := Resolve(t.Context(), []string{n}, profiles, c); err == nil {
			t.Errorf("non-ASCII identifier or CNAME became an ASCII record: %+v", plan)
		}
	}
}

func TestResolveDirectAndWildcardShareOneDomain(t *testing.T) {
	plan, err := Resolve(context.Background(), []string{"example.com", "*.example.com", "www.example.com"}, profiles, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 2 || plan[0].Domain != "example.com" || len(plan[0].Names) != 2 || plan[0].Record != "_acme-challenge.example.com." || plan[0].Profile.ID != "a" || plan[0].ViaCNAME {
		t.Fatalf("%+v", plan)
	}
}

func TestResolveFollowsACNAMEToAnotherProfile(t *testing.T) {
	c := cnames{to: map[string]string{"_acme-challenge.example.com.": "x.acme.example.net."}}
	plan, err := Resolve(context.Background(), []string{"example.com"}, profiles, c)
	if err != nil {
		t.Fatal(err)
	}
	if !plan[0].ViaCNAME || plan[0].Record != "x.acme.example.net." || plan[0].Profile.ID != "b" || plan[0].Zone != "acme.example.net" {
		t.Fatalf("%+v", plan[0])
	}
}

func TestResolveRefusesACNAMENoProfileCovers(t *testing.T) {
	c := cnames{to: map[string]string{"_acme-challenge.example.com.": "x.elsewhere.org."}}
	_, err := Resolve(context.Background(), []string{"example.com"}, profiles, c)
	var e *Error
	if !errors.As(err, &e) || e.Lookup || !strings.Contains(e.Msg, "delegated by a CNAME to x.elsewhere.org") {
		t.Fatalf("%v", err)
	}
}

func TestResolveALookupFailureIsMarkedAsOne(t *testing.T) {
	_, err := Resolve(context.Background(), []string{"example.com"}, profiles, cnames{err: errors.New("the CNAMEs at x loop")})
	var e *Error
	if !errors.As(err, &e) || !e.Lookup || !strings.Contains(e.Msg, "loop") {
		t.Fatalf("%v", err)
	}
}

func TestResolveDoesNotAskAResolverThatIsNotConfigured(t *testing.T) {
	c := cnames{off: true, err: errors.New("must not be asked")}
	if _, err := Resolve(context.Background(), []string{"example.com"}, profiles, c); err != nil {
		t.Fatal(err)
	}
}

func TestResolveRefusesAnUncoveredNameAndAnAmbiguousZone(t *testing.T) {
	_, err := Resolve(context.Background(), []string{"example.org"}, profiles, nil)
	if err == nil || !strings.Contains(err.Error(), "no DNS profile of this certificate covers example.org") {
		t.Fatalf("%v", err)
	}
	both := append([]Profile{}, profiles...)
	both = append(both, Profile{ID: "c", Name: "twin", Zones: []string{"EXAMPLE.com."}})
	_, err = Resolve(context.Background(), []string{"example.com"}, both, nil)
	if err == nil || !strings.Contains(err.Error(), "more than one of the DNS profiles") {
		t.Fatalf("%v", err)
	}
}

func TestZoneOfTakesTheLongestZone(t *testing.T) {
	if z := ZoneOf("_acme-challenge.a.b.example.com.", []string{"example.com", "b.example.com", "xexample.com"}); z != "b.example.com" {
		t.Fatalf("got %q", z)
	}
	if z := ZoneOf("notexample.com", []string{"example.com"}); z != "" {
		t.Fatalf("a name that merely ends in the zone's text is not in it: %q", z)
	}
}

// A zone with "*.example.com CNAME example.com" answers a CNAME for every name
// that does not exist, the challenge name included. That is not a delegation:
// following it would write the record at the top of the zone. (Found on a real
// zone before the first issuance.)
func TestResolveDoesNotTakeAWildcardForADelegation(t *testing.T) {
	c := cnames{to: map[string]string{
		"_acme-challenge.www.example.com.":       "example.com.",
		"_vernimp-no-such-name.www.example.com.": "example.com.",
	}}
	plan, err := Resolve(context.Background(), []string{"www.example.com"}, profiles, c)
	if err != nil {
		t.Fatal(err)
	}
	if plan[0].ViaCNAME || plan[0].Record != "_acme-challenge.www.example.com." || plan[0].WildcardCNAME != "example.com." || plan[0].Profile.ID != "a" {
		t.Fatalf("%+v", plan[0])
	}
}

// A CNAME someone made at the challenge name is still followed when the zone
// also has a wildcard: the name that cannot exist then points elsewhere.
func TestResolveFollowsADelegationBesideAWildcard(t *testing.T) {
	c := cnames{to: map[string]string{
		"_acme-challenge.example.com.":       "x.acme.example.net.",
		"_vernimp-no-such-name.example.com.": "example.com.",
	}}
	plan, err := Resolve(context.Background(), []string{"example.com"}, profiles, c)
	if err != nil {
		t.Fatal(err)
	}
	if !plan[0].ViaCNAME || plan[0].Record != "x.acme.example.net." || plan[0].WildcardCNAME != "" || plan[0].Profile.ID != "b" {
		t.Fatalf("%+v", plan[0])
	}
}

// A wildcard that points outside every profile must not make the name
// unanswerable, and when no profile covers the name itself the refusal says
// that the CNAME is a wildcard's.
func TestResolveWildcardToAnotherZoneIsIgnoredAndExplained(t *testing.T) {
	c := cnames{to: map[string]string{
		"_acme-challenge.www.example.com.":       "parked.elsewhere.org.",
		"_vernimp-no-such-name.www.example.com.": "parked.elsewhere.org.",
		"_acme-challenge.www.example.org.":       "parked.elsewhere.org.",
		"_vernimp-no-such-name.www.example.org.": "parked.elsewhere.org.",
	}}
	plan, err := Resolve(context.Background(), []string{"www.example.com"}, profiles, c)
	if err != nil || plan[0].ViaCNAME || plan[0].Profile.ID != "a" {
		t.Fatalf("%+v %v", plan, err)
	}
	_, err = Resolve(context.Background(), []string{"www.example.org"}, profiles, c)
	if err == nil || !strings.Contains(err.Error(), "comes from a wildcard record and is not a delegation") {
		t.Fatalf("%v", err)
	}
}

// ---- profiles that answer through a CNAME of their own (acme-dns) ----

var acmednsProfile = Profile{ID: "ad", Name: "acme-dns", Zones: []string{"example.com"},
	Delegation: func(challenge string) (string, bool) {
		if strings.EqualFold(challenge, "_acme-challenge.example.com.") {
			return "u1.auth.example.net", true
		}
		return "", false
	}}

func TestResolveSaysWhichCNAMEAnAcmeDNSProfileNeeds(t *testing.T) {
	ps := []Profile{acmednsProfile}
	// Present and right: the profile answers, and the record is the account's name.
	ok := cnames{to: map[string]string{"_acme-challenge.example.com.": "U1.auth.example.net."}}
	plan, err := Resolve(context.Background(), []string{"example.com", "*.example.com"}, ps, ok)
	if err != nil || len(plan) != 1 || plan[0].Profile.ID != "ad" || plan[0].Record != "u1.auth.example.net." || !plan[0].ViaCNAME {
		t.Fatalf("right CNAME: %+v %v", plan, err)
	}
	// Missing: the refusal is the record to create, name and target.
	_, err = Resolve(context.Background(), []string{"example.com"}, ps, cnames{})
	var e *Error
	if !errors.As(err, &e) || e.Delegation == nil || e.Delegation.Name != "_acme-challenge.example.com" || e.Delegation.Target != "u1.auth.example.net" || e.Delegation.Found != "" || e.Lookup {
		t.Fatalf("missing CNAME: %#v", err)
	}
	if !strings.Contains(err.Error(), "create the DNS record _acme-challenge.example.com CNAME u1.auth.example.net") {
		t.Errorf("message: %v", err)
	}
	// Pointing elsewhere: says where it points and what it has to be.
	_, err = Resolve(context.Background(), []string{"example.com"}, ps, cnames{to: map[string]string{"_acme-challenge.example.com.": "other.example.org."}})
	if !errors.As(err, &e) || e.Delegation == nil || e.Delegation.Found != "other.example.org" {
		t.Fatalf("wrong CNAME: %#v", err)
	}
	if !strings.Contains(err.Error(), "points to other.example.org") || !strings.Contains(err.Error(), "change the DNS record to _acme-challenge.example.com CNAME u1.auth.example.net") {
		t.Errorf("message: %v", err)
	}
	// Not checkable: the plan does not invent a refusal; the profile answers.
	plan, err = Resolve(context.Background(), []string{"example.com"}, ps, cnames{off: true})
	if err != nil || plan[0].Profile.ID != "ad" || plan[0].ViaCNAME || plan[0].Record != "u1.auth.example.net." {
		t.Fatalf("unchecked: %+v %v", plan, err)
	}
	// A CNAME into the zone of another profile is that profile's business.
	plan, err = Resolve(context.Background(), []string{"example.com"}, append([]Profile{acmednsProfile}, profiles[1]), cnames{to: map[string]string{"_acme-challenge.example.com.": "x.acme.example.net."}})
	if err != nil || plan[0].Profile.ID != "b" {
		t.Fatalf("other profile: %+v %v", plan, err)
	}
}
