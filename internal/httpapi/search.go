package httpapi

import (
	"cmp"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/acmeserver"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Bounds of one search.
const (
	searchMinQuery = 2   // characters
	searchMaxQuery = 256 // bytes
	searchPage     = 5   // results of each kind unless limit says otherwise
	searchMaxPage  = 50
	// A shorter run of hex digits is a fingerprint prefix too often by chance.
	searchMinDigits = 8
)

type searchVersion struct {
	ID      string `json:"id"`
	Number  int    `json:"number"`
	Matched string `json:"matched"`
	// Unreleased says that VERNIMP keeps this version from its device.
	Unreleased bool `json:"unreleased,omitempty"`
}

type searchResult struct {
	ID            string         `json:"id"`
	Name          string         `json:"name"`
	Detail        string         `json:"detail,omitempty"`
	Environment   string         `json:"environment,omitempty"`
	State         string         `json:"state,omitempty"`
	Type          string         `json:"type,omitempty"`
	Category      store.Category `json:"category,omitempty"` // of a certificate: the list that shows it
	Archived      bool           `json:"archived,omitempty"`
	Version       *searchVersion `json:"version,omitempty"`
	ConsumerID    string         `json:"consumerId,omitempty"`
	CertificateID string         `json:"certificateId,omitempty"`
	ObjectType    string         `json:"objectType,omitempty"`
	ObjectID      string         `json:"objectId,omitempty"`

	rank int
}

type searchGroup struct {
	Kind    string         `json:"kind"`
	Total   int            `json:"total"`
	Results []searchResult `json:"results"`
}

// searchQuery is what somebody typed, ready to compare.
type searchQuery struct {
	text  string
	words []string
	// digits is the query as hex digits when it can be a fingerprint or serial.
	digits string
}

func parseSearch(raw string) (searchQuery, error) {
	q := searchQuery{text: strings.ToLower(strings.TrimSpace(raw))}
	if len(raw) > searchMaxQuery || utf8.RuneCountInString(q.text) < searchMinQuery {
		return q, fmt.Errorf("%w: search for %d to %d characters", errBadRequest, searchMinQuery, searchMaxQuery)
	}
	q.words = strings.Fields(q.text)
	digits := q.text
	// As openssl x509 and the certificate tools print them.
	for _, label := range []string{"sha256 fingerprint=", "sha256:", "sha-256:", "serial=", "0x"} {
		digits = strings.TrimPrefix(digits, label)
	}
	digits = strings.NewReplacer(":", "", " ", "", "-", "").Replace(digits)
	if digits != "" && strings.Trim(digits, "0123456789abcdef") == "" {
		q.digits = digits
	}
	return q, nil
}

// match compares the query with an object. Every word has to occur, and at
// least one of them in what identifies the object: its environment or another
// context alone is no hit. Detail is the value that explains the hit.
func (q searchQuery) match(name string, values []string, context ...string) (rank int, detail string, ok bool) {
	lower := strings.ToLower(name)
	own := strings.ToLower(strings.Join(append([]string{name}, values...), "\n"))
	all := own + "\n" + strings.ToLower(strings.Join(context, "\n"))
	identified, inName := false, true
	for _, word := range q.words {
		if !strings.Contains(all, word) {
			return 0, "", false
		}
		identified = identified || strings.Contains(own, word)
		inName = inName && strings.Contains(lower, word)
	}
	if !identified {
		return 0, "", false
	}
	for _, value := range values {
		if detail == "" {
			detail = value
		}
		if slices.ContainsFunc(q.words, func(word string) bool { return strings.Contains(strings.ToLower(value), word) }) {
			detail = value
			break
		}
	}
	switch {
	case lower == q.text:
		return 0, detail, true
	case strings.HasPrefix(lower, q.text):
		return 1, detail, true
	case inName:
		return 2, detail, true
	}
	return 3, detail, true
}

// searchSource finds objects of one kind. list is the read route that shows the
// same objects: whoever may not call it does not learn that the kind exists,
// and whoever may gets the owner filter that route applies.
type searchSource struct {
	kind, list string
	// manage: settings objects are offered to administrators only.
	manage bool
	// recent results stay in the order of their list, newest first.
	recent bool
	find   func(*call, searchQuery) ([]searchResult, error)
}

func (s *Server) searchSources() []searchSource {
	return []searchSource{
		{kind: "certificate", list: "/api/v1/certificates", find: s.searchCertificates},
		{kind: "consumer", list: "/api/v1/consumers", find: s.searchConsumers},
		{kind: "service", list: "/api/v1/consumers", find: s.searchServices},
		{kind: "monitored_endpoint", list: "/api/v1/discovery/monitored-endpoints", find: s.searchWatched},
		{kind: "host", list: "/api/v1/hosts", find: s.searchHosts},
		{kind: "connection", list: "/api/v1/connection-profiles", find: s.searchConnections},
		{kind: "request", list: "/api/v1/requests", recent: true, find: s.searchRequests},
		{kind: "job", list: "/api/v1/jobs", recent: true, find: s.searchJobs},
		{kind: "alert", list: "/api/v1/alerts", recent: true, find: s.searchAlerts},
		{kind: "approval", list: "/api/v1/approvals", recent: true, find: s.searchApprovals},
		{kind: "ca_profile", list: "/api/v1/ca-profiles", manage: true, find: s.searchCAProfiles},
		{kind: "dns_profile", list: "/api/v1/dns-profiles", manage: true, find: s.searchDNSProfiles},
		{kind: "team", list: "/api/v1/teams", manage: true, find: s.searchTeams},
		{kind: "notification_channel", list: "/api/v1/notification-channels", manage: true, find: s.searchChannels},
	}
}

// searchable returns the sources the caller may list, with the call as that
// list's route would see it.
func (s *Server) searchable(c *call) ([]searchSource, *call) {
	routes := map[string]route{}
	for _, rt := range s.routes() {
		if rt.method == http.MethodGet {
			routes[rt.path] = rt
		}
	}
	as := *c
	role := authz.Role(c.user.Role)
	var out []searchSource
	for _, source := range s.searchSources() {
		rt, known := routes[source.list]
		if !known || source.manage && !authz.Allow(role, authz.Manage) {
			continue
		}
		// allowTeamRoute limits what as reads to the caller's teams.
		if authz.Allow(role, rt.action) || allowTeamRoute(&as, rt) {
			out = append(out, source)
		}
	}
	return out, &as
}

// search reads the objects the caller can list and changes nothing.
func (s *Server) search(c *call) (int, any, error) {
	params := c.r.URL.Query()
	query, err := parseSearch(params.Get("q"))
	if err != nil {
		return failed(err)
	}
	number := func(name string, standard, low, high int) (int, error) {
		if !params.Has(name) {
			return standard, nil
		}
		n, err := strconv.Atoi(params.Get(name))
		if err != nil || n < low || n > high {
			return 0, fmt.Errorf("%w: %s is a number from %d to %d", errBadRequest, name, low, high)
		}
		return n, nil
	}
	limit, err := number("limit", searchPage, 1, searchMaxPage)
	if err != nil {
		return failed(err)
	}
	offset, err := number("offset", 0, 0, 1_000_000)
	if err != nil {
		return failed(err)
	}
	sources, as := s.searchable(c)
	kinds := make([]string, len(sources))
	for i, source := range sources {
		kinds[i] = source.kind
	}
	if kind := params.Get("kind"); params.Has("kind") {
		// One answer for a kind that does not exist and one this role cannot open.
		at := slices.Index(kinds, kind)
		if at < 0 {
			return failed(fmt.Errorf("%w: you cannot search this kind", errBadRequest))
		}
		sources = sources[at : at+1]
	} else if offset != 0 {
		return failed(fmt.Errorf("%w: offset needs a kind", errBadRequest))
	}
	groups := []searchGroup{}
	for _, source := range sources {
		found, err := source.find(as, query)
		if err != nil {
			return failed(err)
		}
		if len(found) == 0 {
			continue
		}
		slices.SortStableFunc(found, func(a, b searchResult) int {
			if order := cmp.Compare(a.rank, b.rank); order != 0 || source.recent {
				return order
			}
			return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
		})
		from := min(offset, len(found))
		page := found[from:min(from+limit, len(found))]
		if source.kind == "certificate" {
			// Read for the results of one answer only, never for every match.
			ids := make([]string, len(page))
			for i, found := range page {
				ids[i] = found.ID
			}
			categories, err := store.Categories(c.r.Context(), s.db(), ids)
			if err != nil {
				return failed(err)
			}
			devices, err := s.hasDevices(as)
			if err != nil {
				return failed(err)
			}
			for i := range page {
				if devices {
					page[i].Category = store.CategoryOf(categories, page[i].ID)
				}
				enrolled, err := acmeserver.CertificateSource(c.r.Context(), s.db(), page[i].ID)
				if err != nil {
					return failed(err)
				}
				page[i].Type = enrolled.Source
			}
		}
		groups = append(groups, searchGroup{source.kind, len(found), page})
	}
	return ok(map[string]any{"searched": kinds, "groups": groups})
}

// hasDevices says whether the caller's own inventory has two lists. Without
// one certificate of a device a result names none, and what others have is
// nobody's business.
func (s *Server) hasDevices(c *call) (bool, error) {
	certs, err := s.visibleCertificates(c)
	if err != nil {
		return false, err
	}
	categories, err := store.Categories(c.r.Context(), s.db(), nil)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(certs, func(cert store.Certificate) bool {
		return !cert.Archived && store.CategoryOf(categories, cert.ID) == store.Devices
	}), nil
}

// visibleCertificates returns what GET /api/v1/certificates lists to the
// caller, with archived ones for whoever may list those.
func (s *Server) visibleCertificates(c *call) ([]store.Certificate, error) {
	all, err := store.ListCertificates(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(cert store.Certificate) bool {
		return cert.Archived && (c.user.Role != string(authz.Admin) || approval.IsMCP(c.r.Context())) || !authz.VisibleOwner(c.r.Context(), cert.OwnerTeamID)
	}), nil
}

func (s *Server) searchCertificates(c *call, q searchQuery) ([]searchResult, error) {
	ctx := c.r.Context()
	certs, err := s.visibleCertificates(c)
	if err != nil {
		return nil, err
	}
	profiles, err := store.ListCAProfiles(ctx, s.db())
	if err != nil {
		return nil, err
	}
	issuer := map[string]string{}
	for _, p := range profiles {
		issuer[p.ID] = p.Name
	}
	marked := map[string]store.VersionMark{}
	if q.digits != "" {
		found, err := s.versions.Find(ctx, s.db(), q.digits, searchMinDigits)
		if err != nil {
			return nil, err
		}
		for _, m := range found {
			marked[m.CertificateID] = m // the newest of several
		}
	}
	var out []searchResult
	for _, cert := range certs {
		r := searchResult{ID: cert.ID, Name: cert.Name, Environment: cert.Environment, Archived: cert.Archived}
		values := append(slices.Clone(cert.Names), issuer[cert.CAProfileID])
		matched := false
		r.rank, r.Detail, matched = q.match(cert.Name, values, cert.Environment, "certificate", archivedWord(cert.Archived))
		if m, hit := marked[cert.ID]; hit {
			number, err := store.VersionNumber(ctx, s.db(), m)
			if err != nil {
				return nil, err
			}
			held, err := store.VersionUnreleased(ctx, s.db(), m.ID)
			if err != nil {
				return nil, err
			}
			r.rank, r.Version, matched = 0, &searchVersion{m.ID, number, "serial", held}, true
			if len(q.digits) >= searchMinDigits && strings.HasPrefix(m.Fingerprint, q.digits) {
				r.Version.Matched = "fingerprint"
			}
			if r.Detail == "" && len(cert.Names) > 0 {
				r.Detail = cert.Names[0]
			}
		}
		if matched {
			out = append(out, r)
		}
	}
	return out, nil
}

func archivedWord(archived bool) string {
	if archived {
		return "archived"
	}
	return ""
}

// visibleConsumers returns what GET /api/v1/consumers lists to the caller.
func (s *Server) visibleConsumers(c *call) ([]store.Consumer, error) {
	all, err := store.ListConsumers(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(all, func(consumer store.Consumer) bool {
		return !authz.VisibleOwner(c.r.Context(), consumer.OwnerTeamID)
	}), nil
}

func (s *Server) adapterName(kind string) string {
	if a, err := s.Service.Adapters.Get(kind); err == nil {
		return a.Manifest().DisplayName
	}
	return kind
}

// reachableAt is the address of a connection as the console shows it: not for
// an agent or a cloud service, which have none of their own.
func reachableAt(p store.ConnectionProfile) string {
	if p.CredentialCertificatePEM != "" || strings.HasSuffix(strings.ToLower(p.Host), ".vernimp.invalid") {
		return ""
	}
	return net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
}

func (s *Server) connections(c *call) (map[string]store.ConnectionProfile, error) {
	all, err := store.ListConnectionProfiles(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	out := make(map[string]store.ConnectionProfile, len(all))
	for _, p := range all {
		out[p.ID] = p
	}
	return out, nil
}

func (s *Server) searchConsumers(c *call, q searchQuery) ([]searchResult, error) {
	ctx := c.r.Context()
	consumers, err := s.visibleConsumers(c)
	if err != nil {
		return nil, err
	}
	connections, err := s.connections(c)
	if err != nil {
		return nil, err
	}
	global := authz.VisibleOwner(ctx, "")
	var out []searchResult
	for _, consumer := range consumers {
		// A team sees the name of a connection that is available to it and
		// never its address, as in consumerView.
		connection := connections[consumer.ConnectionProfileID]
		where := reachableAt(connection)
		if !global {
			where = connection.Name
			if err := authz.CheckTeamConnection(ctx, s.db(), consumer.OwnerTeamID, consumer.ConnectionProfileID); errors.Is(err, authz.ErrRole) {
				where = ""
			} else if err != nil {
				return nil, err
			}
		}
		rank, detail, matched := q.match(consumer.Name, present(s.adapterName(consumer.Adapter), where), consumer.Environment, "consumer")
		if matched {
			out = append(out, searchResult{ID: consumer.ID, Name: consumer.Name, Detail: detail, Environment: consumer.Environment, rank: rank})
		}
	}
	return out, nil
}

func present(values ...string) []string {
	return slices.DeleteFunc(values, func(v string) bool { return v == "" })
}

// searchServices finds bindings by the endpoints they are observed at.
func (s *Server) searchServices(c *call, q searchQuery) ([]searchResult, error) {
	consumers, err := s.visibleConsumers(c)
	if err != nil {
		return nil, err
	}
	// A consumer's page leaves out a binding whose certificate belongs to a
	// team the caller does not see.
	certs, err := s.visibleCertificates(c)
	if err != nil {
		return nil, err
	}
	bindings, err := store.EndpointBindings(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	serving := make(map[string]store.Consumer, len(consumers))
	for _, consumer := range consumers {
		serving[consumer.ID] = consumer
	}
	served := make(map[string]string, len(certs))
	for _, cert := range certs {
		served[cert.ID] = cert.Name
	}
	var out []searchResult
	for _, b := range bindings {
		consumer, visible := serving[b.ConsumerID]
		certificate, paired := served[b.CertificateID]
		if !visible || !paired {
			continue
		}
		best := searchResult{rank: -1}
		for _, e := range b.Endpoints {
			address := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
			rank, _, matched := q.match(address, present(e.SNI), consumer.Name, certificate, consumer.Environment)
			if matched && (best.rank < 0 || rank < best.rank) {
				best = searchResult{ID: b.ID, Name: address, Detail: consumer.Name + " · " + certificate, Environment: consumer.Environment,
					ConsumerID: consumer.ID, CertificateID: b.CertificateID, rank: rank}
			}
		}
		if best.rank >= 0 {
			out = append(out, best)
		}
	}
	return out, nil
}

func (s *Server) searchWatched(c *call, q searchQuery) ([]searchResult, error) {
	watched, err := store.WatchedEndpoints(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, e := range watched {
		rank, detail, matched := q.match(e.Name, present(net.JoinHostPort(e.Host, strconv.Itoa(e.Port)), e.SNI))
		if matched {
			out = append(out, searchResult{ID: e.ID, Name: e.Name, Detail: detail, rank: rank})
		}
	}
	return out, nil
}

func (s *Server) searchHosts(c *call, q searchQuery) ([]searchResult, error) {
	hosts, err := s.as(c).ListWorkerHosts(c.r.Context())
	if err != nil {
		return nil, err
	}
	global := authz.VisibleOwner(c.r.Context(), "")
	var out []searchResult
	for _, h := range hosts {
		if h.State == "revoked" {
			continue
		}
		// A team sees the host name, environment and state only, as in teamHosts.
		name, values := h.Hostname, []string(nil)
		if global {
			name, values = cmp.Or(h.DisplayName, h.Hostname), present(h.Hostname, h.Address)
		}
		r := searchResult{ID: h.ID, Name: name, Environment: h.Environment, State: h.State}
		if global && h.Unassigned {
			r.Environment = "unassigned"
		}
		matched := false
		if r.rank, r.Detail, matched = q.match(name, values, r.Environment, "host"); matched {
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Server) searchConnections(c *call, q searchQuery) ([]searchResult, error) {
	connections, err := s.connections(c)
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, p := range connections {
		rank, detail, matched := q.match(p.Name, present(s.adapterName(p.Adapter), reachableAt(p)), p.Environment, "connection")
		if matched {
			out = append(out, searchResult{ID: p.ID, Name: p.Name, Detail: detail, Environment: p.Environment, Type: s.credentialKind(p), rank: rank})
		}
	}
	return out, nil
}

// credentialKind says how VERNIMP signs in to a connection. It is empty where a
// person enters no credential: an agent holds its own key, and this server needs none.
func (s *Server) credentialKind(p store.ConnectionProfile) string {
	a, err := s.Service.Adapters.Get(p.Adapter)
	if err != nil {
		return ""
	}
	m := a.Manifest()
	if m.Capabilities.AsyncExternalActor || m.Capabilities.InProcess {
		return ""
	}
	if m.Connection == nil {
		return adapters.SuppliedSecret
	}
	kind, _ := m.Connection.Credential(p.Config)
	return kind
}

func (s *Server) searchRequests(c *call, q searchQuery) ([]searchResult, error) {
	rows, err := s.as(c).RecentCertificateRequests(c.r.Context())
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, r := range rows {
		rank, detail, matched := q.match(r.Input.CertificateName, append(slices.Clone(r.Input.Names), present(r.Input.ConsumerName, r.RequesterName)...), r.Environment, "request", r.State)
		if matched {
			out = append(out, searchResult{ID: r.ID, Name: r.Input.CertificateName, Detail: detail, Environment: r.Environment, State: r.State, Type: r.Kind, rank: rank})
		}
	}
	return out, nil
}

func (s *Server) searchJobs(c *call, q searchQuery) ([]searchResult, error) {
	jobs, err := s.Service.Engine.Jobs(c.r.Context())
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(jobs))
	visible := jobs[:0]
	for _, j := range jobs {
		allowed, err := s.visibleTeamResource(c, j.SubjectType, j.SubjectID)
		if err != nil {
			return nil, err
		}
		if allowed {
			visible, ids = append(visible, j), append(ids, j.SubjectID)
		}
	}
	names, err := s.objectNames(c, ids)
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, j := range visible {
		name := cmp.Or(names[j.SubjectID], j.ID)
		rank, _, matched := q.match(name, []string{j.ID}, "job", words(j.Kind), words(j.State))
		if matched {
			out = append(out, searchResult{ID: j.ID, Name: name, State: j.State, Type: j.Kind, rank: rank})
		}
	}
	return out, nil
}

func words(code string) string { return strings.ReplaceAll(code, "_", " ") }

func (s *Server) searchAlerts(c *call, q searchQuery) ([]searchResult, error) {
	alerts, err := store.ListAlertsByState(c.r.Context(), s.db(), "open")
	if err != nil {
		return nil, err
	}
	views, err := s.alertViews(c, alerts)
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, a := range views {
		name := cmp.Or(a.ObjectName, a.CertificateName)
		rank, _, matched := q.match(a.Title, present(name, a.Message), "alert", a.Severity)
		if matched {
			out = append(out, searchResult{ID: a.ID, Name: a.Title, Detail: name, State: a.Severity, Type: a.Condition,
				CertificateID: a.CertificateID, ObjectType: a.ObjectType, ObjectID: a.ObjectID, rank: rank})
		}
	}
	return out, nil
}

func (s *Server) searchApprovals(c *call, q searchQuery) ([]searchResult, error) {
	return s.searchApprovalsIn(c, q, s.db())
}

// searchApprovalsIn reads the recent approvals and their names from db, one
// statement each however many approvals there are. A team-scoped reader still
// checks each approval's objects through the owner checks of team_access.go.
func (s *Server) searchApprovalsIn(c *call, q searchQuery, db store.Querier) ([]searchResult, error) {
	ctx := c.r.Context()
	recent, err := approval.Recent(ctx, db, store.SearchRecent)
	if err != nil {
		return nil, err
	}
	global := authz.VisibleOwner(ctx, "")
	now := s.Service.Clock.Now()
	var views []approvalView
	var ids []string
	for _, grant := range recent {
		v := approvalView{ID: grant.ID, Kind: grant.Kind, State: grant.Status(now), Action: grant.Action, CertificateID: grant.CertificateID, Objects: grant.Objects}
		if !global {
			var visible bool
			if v, visible, err = s.teamApprovalView(c, grant); err != nil {
				return nil, err
			} else if !visible {
				continue
			}
		}
		views, ids = append(views, v), append(ids, v.CertificateID)
		for _, ref := range v.Objects {
			ids = append(ids, ref.ID)
		}
	}
	names, err := s.objectNamesIn(c, db, ids)
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, v := range views {
		named := present(names[v.CertificateID])
		for _, ref := range v.Objects {
			named = append(named, present(names[ref.ID])...)
		}
		r := searchResult{ID: v.ID, Name: v.ID, State: v.State, Type: v.Action, CertificateID: v.CertificateID}
		if len(named) > 0 {
			r.Name = named[0]
		}
		if v.Kind == "standing" {
			r.Type = v.Kind
			if v.State == "active" {
				// Only the approval list checks whether its scope still holds.
				r.State = ""
			}
		}
		matched := false
		if r.rank, r.Detail, matched = q.match(r.Name, append(slices.Compact(named), v.ID), "approval", words(v.Kind), words(v.Action), words(v.State)); matched {
			if r.Detail == r.Name {
				r.Detail = ""
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *Server) searchCAProfiles(c *call, q searchQuery) ([]searchResult, error) {
	all, err := store.ListCAProfiles(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, p := range all {
		rank, detail, matched := q.match(p.Name, present(p.DirectoryURL), p.Environment, "ca profile", "certificate authority")
		if matched {
			out = append(out, searchResult{ID: p.ID, Name: p.Name, Detail: detail, Environment: p.Environment, Type: p.Source, rank: rank})
		}
	}
	return out, nil
}

func (s *Server) searchDNSProfiles(c *call, q searchQuery) ([]searchResult, error) {
	all, err := store.ListDNSProfiles(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, p := range all {
		rank, detail, matched := q.match(p.Name, append([]string{p.Provider}, p.Zones...), p.Environment, "dns provider")
		if matched {
			out = append(out, searchResult{ID: p.ID, Name: p.Name, Detail: detail, Environment: p.Environment, Type: p.Provider, rank: rank})
		}
	}
	return out, nil
}

func (s *Server) searchTeams(c *call, q searchQuery) ([]searchResult, error) {
	all, err := store.ListTeams(c.r.Context(), s.db())
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, t := range all {
		if rank, _, matched := q.match(t.Name, nil, "team"); matched {
			out = append(out, searchResult{ID: t.ID, Name: t.Name, rank: rank})
		}
	}
	return out, nil
}

func (s *Server) searchChannels(c *call, q searchQuery) ([]searchResult, error) {
	all, err := s.Service.Notifications.Channels(c.r.Context())
	if err != nil {
		return nil, err
	}
	var out []searchResult
	for _, channel := range all {
		if rank, _, matched := q.match(channel.Name, nil, "notification channel", words(channel.Kind)); matched {
			out = append(out, searchResult{ID: channel.ID, Name: channel.Name, Type: channel.Kind, rank: rank})
		}
	}
	return out, nil
}
