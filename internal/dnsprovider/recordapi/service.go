package recordapi

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsplan"
	"github.com/Rismondo-NET/VERNIMP/internal/dnsprovider"
	"github.com/Rismondo-NET/VERNIMP/internal/internalca"
	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// service describes one DNS service whose records are changed through a web
// API. The rules that keep other records safe live once in zoneProvider. A
// service adds its endpoint, its credential and the four calls of a zoneAPI.
type service struct {
	id, name string
	// hosts are the fixed API hosts. The first one is the default. A service
	// without hosts is run by the operator, who enters its address.
	hosts   []string
	fields  []dnsprovider.Field
	help    string
	rank    int
	reset   quotaReset
	connect func(s *session) (zoneAPI, error)
}

// session is what a service needs to build its zoneAPI.
type session struct {
	service service
	cred    map[string]string
	env     dnsprovider.Env
	roots   *x509.CertPool
	server  url.URL
	conns   []*conn
}

// open returns a connection to one of the service's hosts under a base path.
func (s *session) open(host, path string) *conn {
	base := url.URL{Scheme: "https", Host: host, Path: path}
	c := dial(s.service.name, base, s.roots, s.env)
	c.reset = s.service.reset
	s.conns = append(s.conns, c)
	return c
}

// own returns a connection to the server the operator entered.
func (s *session) own(path string) *conn {
	c := s.open(s.server.Host, "/")
	c.base = *s.server.JoinPath(path)
	return c
}

// bearer opens the service's own host with a bearer token.
func (s *session) bearer(path, field string) *conn {
	c := s.open(s.service.hosts[0], path)
	c.headers.Set("Authorization", "Bearer "+s.cred[field])
	return c
}

// hosted is a zone as the service holds it. It can lie above the zone of the
// DNS profile, or below it when a part of the domain is a zone of its own.
type hosted struct {
	name, id string
	ttl      int // lowest TTL of the zone, where the service states one
}

// owner is the challenge name inside its hosted zone.
type owner struct {
	zone hosted
	name string // relative to the zone
	fqdn string // lower case, no final dot
}

// entry is one TXT value at the owner. The id addresses it where the service
// has record IDs. raw is the value as listed, for services that replace or
// delete by value.
type entry struct {
	id, value, raw string
	ttl            int // where a service wants it repeated
}

// zoneAPI is the part that differs between services. None of the calls may
// change a record other than TXT at the owner.
type zoneAPI interface {
	// find returns the hosted zone for the first candidate the account has.
	// Candidates are ordered from the most specific name.
	find(ctx context.Context, candidates []string) (hosted, bool, error)
	// list returns every TXT value at the owner.
	list(ctx context.Context, o owner) ([]entry, error)
	// add adds value next to the current ones.
	add(ctx context.Context, o owner, value string, current []entry) error
	// remove removes only e. A record that is already gone returns errGone.
	remove(ctx context.Context, o owner, e entry, current []entry) error
}

// publisher is a zoneAPI whose changes take effect only after a separate call.
// The engine makes it whenever it has seen the wanted state, also when nothing
// had to be written, because an earlier attempt may have stopped before it.
type publisher interface {
	publish(ctx context.Context, z hosted) error
}

// sessioned is a zoneAPI that signs in for a session and should end it. After
// signOut the next call signs in again, also when the service did not confirm.
type sessioned interface {
	signOut(ctx context.Context)
}

var errGone = errors.New("record already gone")

// gone turns the 404 of a deletion into errGone.
func gone(status int, err error) error {
	if err != nil && status == http.StatusNotFound {
		return errGone
	}
	return err
}

var recordID = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

func (s service) definition() dnsprovider.Definition {
	locks := &ownerLocks{busy: map[string]chan struct{}{}}
	build := func(credential vault.Secret, env dnsprovider.Env) (*zoneProvider, error) {
		return s.build(credential, env, locks)
	}
	return dnsprovider.Definition{
		ID: s.id, DisplayName: s.name, Help: s.help, Tested: dnsprovider.SimulatedOnly, Rank: s.rank, Fields: s.fields,
		New: func(credential vault.Secret, env dnsprovider.Env) (dnsprovider.Provider, error) {
			p, err := build(credential, env)
			if err != nil {
				return nil, err
			}
			if len(s.hosts) == 0 {
				return ownServer{p}, nil
			}
			return p, nil
		},
	}
}

func (s service) build(credential vault.Secret, env dnsprovider.Env, locks *ownerLocks) (*zoneProvider, error) {
	cred, err := s.read(credential)
	if err != nil {
		return nil, err
	}
	if err := checkEnv(s.name, env); err != nil {
		return nil, err
	}
	for _, zone := range env.Zones {
		// The search for the closest zone ends at two labels, so that it never
		// asks a service for a top-level domain.
		if !strings.Contains(strings.TrimSuffix(zone, "."), ".") {
			return nil, errors.New(s.name + " requires a DNS zone with at least two labels, such as example.com")
		}
	}
	session := &session{service: s, cred: cred, env: env}
	if len(s.hosts) == 0 {
		if err := session.readServer(); err != nil {
			return nil, err
		}
	}
	api, err := s.connect(session)
	if err != nil {
		return nil, err
	}
	return &zoneProvider{service: s, api: api, conns: session.conns, zones: slices.Clone(env.Zones), locks: locks, sleep: env.Sleep}, nil
}

func checkEnv(name string, env dnsprovider.Env) error {
	if len(env.Zones) == 0 {
		return errors.New(name + " requires at least one DNS zone")
	}
	for _, zone := range env.Zones {
		if !namepolicy.ASCII(zone) || !internalca.ValidDNSName(strings.ToLower(strings.TrimSuffix(zone, "."))) {
			return errors.New(name + " requires a valid DNS zone")
		}
	}
	if env.Guard == nil || env.Now == nil {
		return errors.New(name + " requires a network guard and clock")
	}
	return nil
}

// read parses the credential. Its errors name the field, never the value.
func (s service) read(credential vault.Secret) (map[string]string, error) {
	var cred map[string]string
	if json.Unmarshal(credential.Reveal(), &cred) != nil || cred == nil {
		return nil, errors.New(s.name + " needs a credential with text fields only")
	}
	for name := range cred {
		if !slices.ContainsFunc(s.fields, func(f dnsprovider.Field) bool { return f.Name == name }) {
			return nil, errors.New(s.name + " does not have one of the given credential fields")
		}
	}
	for _, f := range s.fields {
		v := cred[f.Name]
		if v == "" {
			if v = f.Default; v == "" {
				if f.Required {
					return nil, fmt.Errorf("Enter the %s", f.Description)
				}
				continue
			}
			cred[f.Name] = v
		}
		if f.Choices != nil {
			choices, err := f.Choices(context.Background())
			if err != nil || !slices.ContainsFunc(choices, func(c dnsprovider.Choice) bool { return c.Value == v }) {
				return nil, fmt.Errorf("Choose one of the listed values for %s", f.Description)
			}
			continue
		}
		limit := 4096
		if f.Multiline {
			limit = 64 << 10
		}
		// Passwords are free text. Everything else ends up in a header, a
		// path or a key parser and has neither spaces nor other alphabets.
		// The name of a DNS view may contain spaces as well.
		password := strings.HasSuffix(f.Name, "password") || f.Name == "view"
		bad := strings.IndexFunc(v, func(r rune) bool {
			if f.Multiline {
				return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t'
			}
			return password && !unicode.IsPrint(r) || !password && (r < 33 || r > 126)
		})
		if len(v) > limit || bad >= 0 || password && strings.TrimSpace(v) != v {
			return nil, fmt.Errorf("Enter a valid %s without spaces or line breaks", f.Description)
		}
	}
	return cred, nil
}

// zoneProvider holds the rules common to every service:
//
//   - It writes only the _acme-challenge names inside the zones of the profile.
//   - It lists before it writes, so that repeating a call changes nothing.
//   - It adds and removes single values. Other values at the name stay.
//   - A write counts as done when a listing shows it, whatever the API answered.
type zoneProvider struct {
	service service
	api     zoneAPI
	conns   []*conn
	zones   []string
	locks   *ownerLocks
	sleep   func(context.Context, time.Duration) error
}

// ownServer is a provider at an address the operator entered. The address has
// to stay when the credential is replaced, because records wait there.
type ownServer struct{ *zoneProvider }

func (p ownServer) ProfileIdentity() string { return p.conns[0].base.String() }

func (p *zoneProvider) PropagationDelay() time.Duration { return 0 }

func (p *zoneProvider) Hosts() []string {
	var out []string
	for _, c := range p.conns {
		if !slices.Contains(out, c.base.Host) {
			out = append(out, c.base.Host)
		}
	}
	return out
}

func (p *zoneProvider) fail(kind remote.Kind, code, message string) error {
	return p.conns[0].fail(kind, code, message)
}

func (p *zoneProvider) locate(ctx context.Context, fqdn, value string) (owner, error) {
	zone := dnsplan.ZoneOf(fqdn, p.zones)
	if _, ok := dnsprovider.ChallengeRelative(fqdn, zone); !ok || !challenge.MatchString(value) {
		return owner{}, p.fail(remote.Terminal, cause.DNSUpdateRefused, "only challenge TXT values in a configured zone are allowed")
	}
	fqdn = strings.ToLower(strings.TrimSuffix(fqdn, "."))
	var candidates []string
	for name := strings.TrimPrefix(fqdn, "_acme-challenge."); strings.Contains(name, "."); {
		candidates = append(candidates, name)
		_, name, _ = strings.Cut(name, ".")
	}
	if len(candidates) == 0 {
		return owner{}, p.fail(remote.Terminal, cause.DNSUpdateRefused, "the challenge name is not below a zone with at least two labels")
	}
	z, found, err := p.api.find(ctx, candidates)
	if err != nil {
		return owner{}, err
	}
	z.name = strings.ToLower(strings.TrimSuffix(z.name, "."))
	name, inside := strings.CutSuffix(fqdn, "."+z.name)
	if !found || !inside || !slices.Contains(candidates, z.name) {
		return owner{}, p.fail(remote.Terminal, cause.DNSUpdateRefused, "the account has no zone for the challenge name, or the credential may not read it")
	}
	return owner{z, name, fqdn}, nil
}

func matching(entries []entry, value string) []entry {
	var out []entry
	for _, e := range entries {
		if e.value == value {
			out = append(out, e)
		}
	}
	return out
}

// await lists until want holds. Some services answer a write before their
// listing shows it. The waits are short and few, and the caller repeats the
// whole step later when they do not suffice.
func (p *zoneProvider) await(ctx context.Context, o owner, want func([]entry) bool) ([]entry, bool, error) {
	for wait := time.Second; ; wait *= 2 {
		current, err := p.api.list(ctx, o)
		if err != nil || want(current) {
			return current, err == nil, err
		}
		if p.sleep == nil || wait > 8*time.Second {
			return current, false, nil
		}
		if err := p.sleep(ctx, wait); err != nil {
			return current, false, nil
		}
	}
}

// settled reports a refusal that leaves no doubt that nothing was written and
// that another listing would not change.
func settled(err error) bool {
	return isKind(err, remote.Unauthorized, remote.RateLimited)
}

func (p *zoneProvider) Present(ctx context.Context, fqdn, value string) error {
	defer p.done(ctx)
	o, err := p.locate(ctx, fqdn, value)
	if err != nil {
		return err
	}
	unlock, err := p.lock(ctx, o)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := p.api.list(ctx, o)
	if err != nil {
		return err
	}
	if len(matching(current, value)) != 0 {
		return p.publishNew(ctx, o)
	}
	written := p.api.add(ctx, o, value, current)
	if settled(written) {
		return written
	}
	// An answer can be lost after the change, and another writer can have
	// created this value. Only the listing decides. Never write twice here.
	has := func(now []entry) bool { return len(matching(now, value)) != 0 }
	if written != nil && !isKind(written, remote.Unknown) {
		now, err := p.api.list(ctx, o)
		switch {
		case err != nil:
			return p.unseen(err)
		case has(now):
			return p.publishNew(ctx, o)
		case !slices.Equal(now, current):
			// Refused because of a change by somebody else, not for good.
			return p.conns[0].changed()
		}
		return written
	}
	_, ok, err := p.await(ctx, o, has)
	switch {
	case ok:
		return p.publishNew(ctx, o)
	case err != nil:
		return p.unseen(err)
	case written != nil:
		return written
	}
	return p.fail(remote.Unknown, cause.DNSWriteUnknown, "the listing does not show the TXT record yet")
}

// unseen reports a failure after a change was sent. Whatever the reason, the
// record may exist, so the caller has to plan its removal: the kind is always
// Unknown. A pause that the service asked for stays in the error.
func (p *zoneProvider) unseen(err error) error {
	out := &remote.Error{Kind: remote.Unknown, Host: p.conns[0].base.Host}
	reason := "its state could not be read"
	if e, ok := remote.As(err); ok {
		out.RetryAfter = e.RetryAfter
		if e.Host != "" {
			out.Host = e.Host
		}
		switch e.Kind {
		case remote.Unauthorized:
			reason = "the API then rejected the credential"
		case remote.RateLimited:
			reason = "the API then limited the requests"
			// Without a stated pause the caller would try the removal at once.
			out.RetryAfter = max(out.RetryAfter, time.Minute)
		}
	}
	out.Msg = p.service.name + ": the TXT record may exist, but " + reason
	return cause.With(out, cause.DNSWriteUnknown, nil)
}

// lock waits for other changes to the name. Giving up the wait is no failure of
// the service, and nothing was sent.
func (p *zoneProvider) lock(ctx context.Context, o owner) (func(), error) {
	unlock, err := p.locks.acquire(ctx, o.fqdn)
	if err != nil {
		return nil, p.fail(remote.Retryable, cause.DNSProviderUnavailable, "another change to the same name did not finish in time")
	}
	return unlock, nil
}

// done ends a session at the service. A failure is of no consequence: the
// change is confirmed by then, and the session expires by itself.
func (p *zoneProvider) done(ctx context.Context) {
	if api, ok := p.api.(sessioned); ok {
		api.signOut(ctx)
	}
}

func (p *zoneProvider) publish(ctx context.Context, o owner) error {
	if api, ok := p.api.(publisher); ok {
		return api.publish(ctx, o.zone)
	}
	return nil
}

// publishNew publishes a zone in which the record of Present is stored.
func (p *zoneProvider) publishNew(ctx context.Context, o owner) error {
	if err := p.publish(ctx, o); err != nil {
		return p.unseen(err)
	}
	return nil
}

func (p *zoneProvider) CleanUp(ctx context.Context, fqdn, value string) error {
	defer p.done(ctx)
	o, err := p.locate(ctx, fqdn, value)
	if err != nil {
		return err
	}
	unlock, err := p.lock(ctx, o)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := p.api.list(ctx, o)
	if err != nil {
		return err
	}
	for range maxDeletes {
		own := matching(current, value)
		if len(own) == 0 {
			return p.publish(ctx, o)
		}
		removed := p.api.remove(ctx, o, own[0], current)
		if removed != nil && !errors.Is(removed, errGone) && !isKind(removed, remote.Unknown) {
			if settled(removed) {
				return removed
			}
			now, err := p.api.list(ctx, o)
			if err == nil && len(matching(now, value)) == 0 {
				return p.publish(ctx, o)
			}
			return removed
		}
		// The listing has to confirm each removal before the next one.
		now, ok, err := p.await(ctx, o, func(now []entry) bool { return len(matching(now, value)) < len(own) })
		if err != nil {
			if isKind(removed, remote.Unknown) {
				return removed
			}
			return err
		}
		if !ok {
			if isKind(removed, remote.Unknown) {
				return removed
			}
			break
		}
		current = now
	}
	if len(matching(current, value)) == 0 {
		return p.publish(ctx, o)
	}
	return p.fail(remote.Retryable, cause.DNSProviderUnavailable, "the challenge value is still present")
}

// ownerLocks serialises the writes of this process to one name. Services that
// can only replace the whole value list would otherwise lose one of two values
// that are written at the same time, as for a wildcard and its base name.
type ownerLocks struct {
	mu   sync.Mutex
	busy map[string]chan struct{}
}

func (l *ownerLocks) acquire(ctx context.Context, name string) (func(), error) {
	for {
		l.mu.Lock()
		wait, taken := l.busy[name]
		if !taken {
			done := make(chan struct{})
			l.busy[name] = done
			l.mu.Unlock()
			return func() {
				l.mu.Lock()
				delete(l.busy, name)
				l.mu.Unlock()
				close(done)
			}, nil
		}
		l.mu.Unlock()
		select {
		case <-wait:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// probe finds the zone with one request per candidate. get returns the name the
// service answered with, or an empty zone when the answer says "not here". Only
// that and a 404 move on to the parent. A 403 may stand for a delegated zone
// that the credential must not see, and a record in the zone above it would be
// useless. Services that answer 403 for any name outside the account have to
// list their zones instead.
func (c *conn) probe(candidates []string, get func(name string) (hosted, int, error)) (hosted, bool, error) {
	for _, name := range candidates {
		z, status, err := get(name)
		switch {
		case err == nil && z.name != "":
			return z, true, nil
		case err == nil || status == http.StatusNotFound:
		case status == http.StatusForbidden:
			return hosted{}, false, c.fail(remote.Unauthorized, cause.DNSProviderAuth, "the API denied access to "+name+
				". Nothing was written to a zone above it. Give the credential access to the zone that holds this name")
		default:
			return hosted{}, false, err
		}
	}
	return hosted{}, false, nil
}

// closest picks the most specific candidate from a zone listing.
func closest(candidates []string, zones []hosted) (hosted, bool) {
	for _, name := range candidates {
		for _, z := range zones {
			if dnsprovider.EqualDNSName(strings.TrimSuffix(z.name, "."), name) {
				return z, true
			}
		}
	}
	return hosted{}, false
}

// maxListPages bounds listings that the service cannot filter by name.
const maxListPages = 100

// pages calls get for page 1, 2, ... until it reports the last page. A listing
// that is longer than expected fails: a match beyond the end must not be taken
// for a missing record.
func (c *conn) pages(get func(page int) (last bool, err error)) error {
	for page := 1; page <= maxListPages; page++ {
		if last, err := get(page); err != nil || last {
			return err
		}
	}
	return c.fail(remote.Terminal, cause.DNSResponseInvalid, "the listing has more pages than VERNIMP reads")
}

// A repeated identity can hide an omitted row even when totals agree. Keep
// these sets across all pages and check every row before filtering by owner.
type zoneNames map[string]bool

func (names zoneNames) accept(name string) bool {
	key := strings.ToLower(strings.TrimSuffix(name, "."))
	if key == "" || names[key] {
		return false
	}
	names[key] = true
	return true
}

type recordIDs map[uint64]bool

// Empty TXT strings are valid. A missing value at the owner is ambiguous.
func (ids recordIDs) accept(id uint64, atOwnerTXT bool, value *string) bool {
	if id == 0 || ids[id] || atOwnerTXT && value == nil {
		return false
	}
	ids[id] = true
	return true
}

// tally counts what a listing has returned against the total it states. The
// listing is complete only when both agree. A page that is empty too early, or
// a total that changes on the way, fails, because a record may be missing.
type tally struct {
	conn        *conn
	seen, total int
}

func (t *tally) last(page, got, total int) (bool, error) {
	t.seen += got
	if page > 1 && total != t.total || t.seen > total || got == 0 && t.seen < total {
		return false, t.conn.invalid()
	}
	t.total = total
	return t.seen == total, nil
}

// relative and full compare a listed record name with the owner, in the form the
// service documents. Accepting either form would confuse a doubled suffix.
func (o owner) relative(listed string) bool { return dnsprovider.EqualDNSName(listed, o.name) }

func (o owner) full(listed string) bool {
	return dnsprovider.EqualDNSName(strings.TrimSuffix(listed, "."), o.fqdn)
}

func values(pairs ...string) url.Values {
	v := url.Values{}
	for i := 0; i+1 < len(pairs); i += 2 {
		v.Set(pairs[i], pairs[i+1])
	}
	return v
}

// without removes the first occurrence of one value.
func without(all []string, value string) []string {
	if i := slices.Index(all, value); i >= 0 {
		return slices.Delete(slices.Clone(all), i, i+1)
	}
	return all
}

// printable reports whether s can be sent as a token in a header.
func printable(s string) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return r < 33 || r > 126 }) < 0
}

// identifier is a record or zone ID that a service writes as a number or as
// text. Anything that is not a plain ID becomes empty and is refused later.
type identifier string

func (i *identifier) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		text = string(raw)
	}
	if !recordID.MatchString(text) || text == "0" || text == "null" {
		text = ""
	}
	*i = identifier(text)
	return nil
}

// listing collects the TXT entries of one owner over all pages. An unusable ID
// spoils the listing, because the record could then not be removed.
type listing struct {
	conn    *conn
	entries []entry
	invalid bool
}

func (l *listing) add(id identifier, raw string) {
	l.invalid = l.invalid || id == ""
	l.entries = append(l.entries, entry{id: string(id), value: unquote(raw), raw: raw})
}

func (l *listing) result(err error) ([]entry, error) {
	if err == nil && l.invalid {
		err = l.conn.invalid()
	}
	if err != nil {
		return nil, err
	}
	return l.entries, nil
}

// raws returns the values as the service listed them, for services that take
// the whole list.
func raws(entries []entry) []string {
	out := make([]string, 0, len(entries)+1)
	for _, e := range entries {
		out = append(out, e.raw)
	}
	return out
}
