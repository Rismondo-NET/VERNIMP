// Package route53 manages DNS-01 values in one Amazon Route 53 public hosted zone.
package route53

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	ID   = "route53"
	host = "route53.amazonaws.com"
)

var (
	zoneID         = regexp.MustCompile(`^Z[A-Z0-9]{1,31}$`)
	keyID          = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	challengeValue = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
)

func Definition() dnsprovider.Definition {
	return dnsprovider.Definition{
		ID: ID, DisplayName: "Amazon Route 53", Rank: 20, Tested: dnsprovider.SimulatedOnly, SingleZone: true,
		Fields: []dnsprovider.Field{
			{Name: "hosted_zone_id", Description: "Hosted zone ID", Required: true, Hint: "Enter the public zone ID without /hostedzone/. Keep this ID when replacing credentials. For another ID, create a new profile."},
			{Name: "access_key_id", Description: "AWS access key ID", Secret: true, Required: true},
			{Name: "secret_access_key", Description: "AWS secret access key", Secret: true, Required: true},
			{Name: "session_token", Description: "AWS session token", Secret: true, Hint: "Required for temporary credentials. Replace all three values before the session expires."},
		},
		CheckRecord: checkRecord,
		New:         newProvider,
	}
}

// DefinitionForTest sends the signed requests to an in-process service double.
// No endpoint or transport choice is available in a profile.
func DefinitionForTest(double http.RoundTripper) dnsprovider.Definition {
	d := Definition()
	d.LabOnly = true
	d.New = func(secret vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
		if double == nil {
			return nil, errors.New("missing Route 53 test transport")
		}
		p, err := newProvider(secret, env)
		if err != nil {
			return nil, err
		}
		p.(*provider).client.Transport = double
		return p, nil
	}
	return d
}

type provider struct {
	zone, id string
	creds    sigv4.Credentials
	client   *http.Client
	now      func() time.Time
}

func newProvider(secret vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
	var c struct {
		ZoneID string `json:"hosted_zone_id"`
		KeyID  string `json:"access_key_id"`
		Secret string `json:"secret_access_key"`
		Token  string `json:"session_token"`
	}
	if len(env.Zones) != 1 || !internalca.ValidDNSName(env.Zones[0]) || env.Guard == nil || env.Now == nil {
		return nil, errors.New("Route 53 needs one DNS zone, a network guard and a clock")
	}
	if json.Unmarshal(secret.Reveal(), &c) != nil || !zoneID.MatchString(c.ZoneID) {
		return nil, errors.New("Enter the Route 53 hosted zone ID without the path")
	}
	visible := func(v string) bool { return strings.IndexFunc(v, func(r rune) bool { return r < 33 || r > 126 }) < 0 }
	if !keyID.MatchString(c.KeyID) || c.Secret == "" || !visible(c.Secret) || !visible(c.Token) || strings.HasPrefix(c.KeyID, "ASIA") && c.Token == "" {
		return nil, errors.New("Check the AWS access key and include the session token for temporary credentials")
	}
	policy := env.Policy
	policy.Hosts = []string{host}
	policy.PublicOnly = true
	h := env.Guard.Client(policy, netguard.Options{TLS: &tls.Config{MinVersion: tls.VersionTLS12, Time: env.Now}, DisableKeepAlives: true})
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &provider{zone: strings.ToLower(env.Zones[0]), id: c.ZoneID, client: h, now: env.Now,
		creds: sigv4.Credentials{AccessKeyID: vault.SecretString(c.KeyID), SecretAccessKey: vault.SecretString(c.Secret), SessionToken: vault.SecretString(c.Token)}}, nil
}

func (p *provider) ProfileIdentity() string       { return p.id }
func (*provider) Hosts() []string                 { return []string{host} }
func (*provider) PropagationDelay() time.Duration { return 0 }
func (p *provider) Present(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, publish)
}
func (p *provider) CleanUp(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, remove)
}
func (p *provider) CleanUpUnconfirmed(ctx context.Context, fqdn, value string) error {
	return p.change(ctx, fqdn, value, reconcileTest)
}

func checkRecord(fqdn, zone string) error {
	if _, ok := dnsprovider.ChallengeRelative(fqdn, zone); !ok {
		return errors.New("Use a name in the configured zone with _acme-challenge as its first label")
	}
	return nil
}

func (*provider) TestMarker(fqdn, value string) string {
	owner := strings.ToLower(strings.TrimSuffix(fqdn, ".")) + "."
	digest := sha256.Sum256([]byte(owner + "\x00" + value))
	return "vernimp-dns01=" + hex.EncodeToString(digest[:])
}

type record struct{ Value string }

type recordSet struct {
	Name             string
	Type             string
	TTL              *uint32
	MultiValueAnswer *bool                        `xml:"MultiValueAnswer,omitempty"`
	Values           []record                     `xml:"ResourceRecords>ResourceRecord"`
	Extra            []struct{ XMLName xml.Name } `xml:",any"`
}
type change struct {
	Action string
	Set    recordSet `xml:"ResourceRecordSet"`
}
type batch struct {
	XMLName xml.Name `xml:"https://route53.amazonaws.com/doc/2013-04-01/ ChangeResourceRecordSetsRequest"`
	Changes []change `xml:"ChangeBatch>Changes>Change"`
}

type operation int

const (
	publish operation = iota
	remove
	reconcileTest
)

func (p *provider) change(ctx context.Context, fqdn, value string, op operation) error {
	if checkRecord(fqdn, p.zone) != nil || !challengeValue.MatchString(value) {
		return remote.Errorf(remote.Terminal, "Route 53 can change only DNS-01 values in the configured zone")
	}
	owner := strings.ToLower(strings.TrimSuffix(fqdn, ".")) + "."
	current, err := p.read(ctx, owner)
	if err != nil {
		return err
	}

	// Route 53 has no record metadata. Publish an ownership marker in the same
	// transaction. A planned journal entry alone cannot distinguish our lost
	// reply from an identical TXT value which belonged to somebody else.
	txt := record{Value: `"` + value + `"`}
	marker := record{Value: `"` + p.TestMarker(owner, value) + `"`}
	found := slices.Contains(current.Values, txt)
	owned := slices.Contains(current.Values, marker)
	if found != owned {
		return cause.With(remote.Errorf(remote.Conflict, "The Route 53 TXT value or its marker is missing. Check ownership before removing anything"), cause.DNSOwnershipConflict, nil)
	}
	if op == reconcileTest && !found {
		// An in-flight POST can still commit after this read.
		return cause.With(&remote.Error{Kind: remote.Unknown, Host: host,
			Msg: "Route 53 cleanup is unconfirmed", Err: dnsprovider.ErrCleanupUnconfirmed}, cause.DNSWriteUnknown, nil)
	}
	if op == publish && found || op == remove && !found {
		return nil
	}
	next := current
	if op == publish {
		next.Values = append(slices.Clone(current.Values), txt, marker)
	} else {
		next.Values = slices.DeleteFunc(slices.Clone(current.Values), func(v record) bool { return v == txt || v == marker })
	}

	// Exact DELETE and CREATE form one transaction. A concurrent modification
	// invalidates DELETE, and CREATE alone never replaces an existing set.
	var request batch
	if len(current.Values) > 0 {
		request.Changes = append(request.Changes, change{"DELETE", current})
	}
	if len(next.Values) > 0 {
		request.Changes = append(request.Changes, change{"CREATE", next})
	}
	body, err := xml.Marshal(request)
	if err != nil {
		return remote.Errorf(remote.Terminal, "Could not encode the Route 53 change")
	}
	var reply struct {
		XMLName xml.Name `xml:"ChangeResourceRecordSetsResponse"`
		ID      string   `xml:"ChangeInfo>Id"`
		Status  string   `xml:"ChangeInfo>Status"`
	}
	if err := p.call(ctx, "/rrset/", body, &reply); err != nil {
		if cause.Of(err).Code == cause.DNSChangeRejected && remote.KindOf(err) == remote.Terminal {
			// InvalidChangeBatch can also mean a static policy or record error.
			// Compare unordered values and TTL before diagnosing a race.
			after, readErr := p.read(ctx, owner)
			if readErr != nil {
				return readErr
			}
			if !sameSet(current, after) {
				return cause.With(&remote.Error{Host: host, Kind: remote.Retryable, Msg: "The Route 53 TXT set changed during the update"}, cause.DNSETagConflict, nil)
			}
		}
		return err
	}
	if reply.ID == "" || reply.Status != "PENDING" && reply.Status != "INSYNC" {
		return invalidResponse(true)
	}
	return nil
}

func sameSet(a, b recordSet) bool {
	if *a.TTL != *b.TTL || len(a.Values) != len(b.Values) {
		return false
	}
	counts := make(map[record]int, len(a.Values))
	for _, v := range a.Values {
		counts[v]++
	}
	for _, v := range b.Values {
		counts[v]--
		if counts[v] < 0 {
			return false
		}
	}
	return true
}

func (p *provider) read(ctx context.Context, owner string) (recordSet, error) {
	var zone struct {
		XMLName xml.Name `xml:"GetHostedZoneResponse"`
		ID      string   `xml:"HostedZone>Id"`
		Name    string   `xml:"HostedZone>Name"`
		Private *bool    `xml:"HostedZone>Config>PrivateZone"`
	}
	if err := p.call(ctx, "", nil, &zone); err != nil {
		return recordSet{}, err
	}
	if zone.Private == nil || zone.ID == "" || zone.Name == "" {
		return recordSet{}, invalidResponse(false)
	}
	if *zone.Private || strings.TrimPrefix(zone.ID, "/hostedzone/") != p.id || !dnsprovider.EqualDNSName(zone.Name, p.zone+".") {
		return recordSet{}, remote.Errorf(remote.Terminal, "Check that the Route 53 ID identifies the configured public hosted zone")
	}
	var list struct {
		XMLName   xml.Name `xml:"ListResourceRecordSetsResponse"`
		Truncated *bool    `xml:"IsTruncated"`
		Sets      *struct {
			Items []recordSet `xml:"ResourceRecordSet"`
		} `xml:"ResourceRecordSets"`
	}
	q := url.Values{"name": {owner}, "type": {"TXT"}, "maxitems": {"1"}}
	if err := p.call(ctx, "/rrset?"+q.Encode(), nil, &list); err != nil {
		return recordSet{}, err
	}
	if list.Truncated == nil || list.Sets == nil || len(list.Sets.Items) > 1 || len(list.Sets.Items) == 0 && *list.Truncated {
		return recordSet{}, invalidResponse(false)
	}
	ttl := uint32(60)
	empty := recordSet{Name: owner, Type: "TXT", TTL: &ttl}
	// List starts at the requested key. Its first result may be a neighbour.
	if len(list.Sets.Items) == 0 {
		return empty, nil
	}
	set := list.Sets.Items[0]
	if set.Name == "" || set.Type == "" {
		return recordSet{}, invalidResponse(false)
	}
	if !dnsprovider.EqualDNSName(set.Name, owner) || set.Type != "TXT" {
		return empty, nil
	}
	if len(set.Extra) != 0 || set.MultiValueAnswer != nil && *set.MultiValueAnswer {
		return recordSet{}, remote.Errorf(remote.Terminal, "Route 53 requires simple TXT records without routing policies or health checks")
	}
	// Explicit false denotes a simple set. Omit the optional routing field.
	set.MultiValueAnswer = nil
	if set.TTL == nil || len(set.Values) == 0 {
		return recordSet{}, invalidResponse(false)
	}
	for _, row := range set.Values {
		v := row.Value
		if len(v) < 2 || v[0] != '"' || v[len(v)-1] != '"' {
			return recordSet{}, invalidResponse(false)
		}
	}
	return set, nil
}
