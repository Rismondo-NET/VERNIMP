package httpapi

import (
	"cmp"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/notify"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// systemView is a server or device as an administrator knows it: a connection,
// what is delivered through it and the agent that answers there. The tables and
// the routes of those three stay as they are.
type systemView struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Type        string     `json:"type"`
	Via         string     `json:"via"`
	Address     string     `json:"address,omitempty"`
	Environment string     `json:"environment"`
	Paused      bool       `json:"paused"`
	Status      statusView `json:"status"`
	Seen        string     `json:"seen,omitempty"`
	// Place is the one that the status speaks of, when a place is the reason.
	// Without one, Reason is what waits for a person.
	Place  *usedPlace `json:"place,omitempty"`
	Reason *actReason `json:"reason,omitempty"`
	// Incident is the first thing that waits for somebody here. Only the list
	// has it; the page of a system gets all of them.
	Incident       *incidentView `json:"incident,omitempty"`
	Certificates   int           `json:"certificates"`
	ServedNotAfter *string       `json:"servedNotAfter"`
	LastCheckedAt  *string       `json:"lastCheckedAt"`
	Consumers      []nameRef     `json:"consumers"`
	ConnectionID   string        `json:"connectionId,omitempty"`
	HostID         string        `json:"hostId,omitempty"`
	Agent          *agentView    `json:"agent,omitempty"`
}

// actReason names what a person has to act on. Some of it only they can decide,
// such as whether a new computer may join.
type actReason struct {
	Text     string `json:"text"`
	Decision bool   `json:"decision"`
}

// agentTrouble is the alert that says what workerchan.Channel.Trouble names. The
// state of a system does not wait until the alert opens. A wrong clock has no
// alert of its own; the page of the system says it. A silent agent is not here:
// its open alert is among the incidents, so state and alert begin together.
func agentTrouble(h fleetHost) string {
	switch h.trouble {
	case "copied":
		return cause.HostIdentityCopied
	case "restore":
		return cause.HostSuspended
	case "setup", "reinstate", "returns":
		return cause.HostIdentityExpired
	}
	return ""
}

type agentView struct {
	State      string  `json:"state"`
	LastSeenAt *string `json:"lastSeenAt"`
	Version    string  `json:"version,omitempty"`
}

type systemDetail struct {
	systemView
	Places    []usedPlace     `json:"places"`
	Incidents []*incidentView `json:"incidents"`
}

func (s *Server) systemView(f *fleet, id string) systemDetail {
	conn, ref := f.connection[id], f.systemRef(id)
	v := systemView{ID: ref.ID, Name: ref.Name, Type: conn.Adapter, Via: "direct", Environment: conn.Environment, Consumers: []nameRef{}}
	c := condition{paused: len(f.members[id]) > 0}
	var places []int
	var certificates []string
	var trouble string
	for _, member := range f.members[id] {
		consumer := f.consumers[member]
		v.Consumers = append(v.Consumers, nameRef{member, consumer.Name})
		v.Type = consumer.Adapter
		if f.limited {
			v.Environment = consumer.Environment
		}
		c.paused = c.paused && consumer.Paused
		places = append(places, f.placesOn[member]...)
		for _, w := range f.work {
			c.running = c.running || w.consumer == member
		}
	}
	m := s.manifest(v.Type)
	v.Type = cmp.Or(m.DisplayName, v.Type)
	switch {
	case m.Capabilities.InProcess:
		v.Via = "this_server"
	case m.Capabilities.AsyncExternalActor:
		v.Via = "agent"
	}
	if !f.limited {
		v.ConnectionID = conn.ID
		// A connection to a cloud service has no address of its own. Its ID stands there.
		if conn.Host != "" && conn.Host != conn.ID && v.Via == "direct" {
			v.Address = net.JoinHostPort(conn.Host, strconv.Itoa(conn.Port))
		}
		if h, ok := f.host[id]; ok {
			v.Via, v.HostID, v.Address = "agent", h.id, h.address
			v.Environment = cmp.Or(v.Environment, h.environment)
			v.Agent = &agentView{h.state, stamp(h.seen), h.version}
			if h.state == "pending" {
				c.act, c.decision, v.Reason = true, true, &actReason{"New computer", true}
			}
			trouble = agentTrouble(h)
			c.act = c.act || trouble != ""
		}
	}
	// Nobody said what it is, so it is treated as production.
	v.Environment = cmp.Or(v.Environment, "production")
	var checked time.Time
	for _, i := range places {
		p := f.places[i]
		if !slices.Contains(certificates, p.Certificate.ID) {
			certificates = append(certificates, p.Certificate.ID)
			c.leaked = c.leaked || f.leaks(p.Certificate.ID, places)
		}
		if p.checked.After(checked) {
			checked = p.checked
		}
	}
	if p := f.first(places); p != nil {
		v.ServedNotAfter, c.ends = p.ServedNotAfter, p.ends
	}
	c.places, c.planned = places, !slices.ContainsFunc(certificates, func(id string) bool { return !f.planned[id] })
	out := systemDetail{Places: f.usedPlaces(places), Incidents: []*incidentView{}}
	for _, row := range f.single {
		concerns, failed := row.concerns(f, v.ID, certificates)
		if concerns {
			out.Incidents = append(out.Incidents, row)
		}
		// The first one is what the page of the system starts with. What is not
		// known of a place does not explain one that is about something else.
		c.decision = c.decision || concerns && len(out.Incidents) == 1 && (row.decision() || computerOnly(row.shown.kind))
		c.act, c.failed = c.act || concerns, c.failed || failed
	}
	v.Paused, v.Seen, v.Certificates, v.LastCheckedAt = c.paused, f.worstSeen(places), len(certificates), stamp(checked)
	v.Status = f.status(c)
	v.Place = f.reasonPlace(v.Status, places)
	if v.Status.Code != "act" {
		v.Reason = nil
	} else if v.Reason == nil && len(out.Incidents) == 0 {
		title, _ := notify.Words(store.Alert{Condition: trouble, ObjectType: "worker_host"})
		v.Reason = &actReason{title, false}
	} else if v.Reason == nil {
		first := out.Incidents[0]
		v.Reason = &actReason{first.reason(), first.decision()}
	}
	out.systemView = v
	return out
}

// reason names what a system waits for. The title of an alert about a certificate
// that VERNIMP does not manage does not say which service uses it.
func (row *incidentView) reason() string {
	if a := row.shown.alert; a != nil {
		service, _ := a.RenewalEvidence["service"].(string)
		switch {
		case service == "":
		case row.shown.kind == cause.RenewalUnseen:
			return service + ": renewal cannot be seen"
		case row.shown.kind == cause.UnmanagedExpiring && a.RenewalEvidence["ended"] == true:
			return service + ": certificate has ended"
		case row.shown.kind == cause.UnmanagedExpiring:
			return service + ": certificate ends soon"
		}
	}
	return row.Title
}

// concerns reports whether a row is about this system, and whether something
// has failed there. A delivery is about the system it goes to. What has no
// system, such as an order, is about all that use the certificate.
func (row *incidentView) concerns(f *fleet, system string, certificates []string) (concerns, failed bool) {
	for _, m := range row.members {
		here := m.connection != "" && m.connection == system
		if len(m.touches.consumers) > 0 {
			here = slices.ContainsFunc(m.touches.consumers, func(id string) bool { return f.system[id].ID == system })
		} else if m.connection == "" {
			here = slices.ContainsFunc(m.touches.certificates, func(id string) bool { return slices.Contains(certificates, id) })
		}
		concerns, failed = concerns || here, failed || here && m.failed
	}
	return concerns, failed
}

func (s *Server) listSystems(c *call) (int, any, error) {
	f, _, err := s.certificateViews(c, false, false)
	if err != nil {
		return failed(err)
	}
	out := []systemView{}
	for id := range f.systemIDs() {
		v := s.systemView(f, id)
		if len(v.Incidents) > 0 {
			v.Incident = v.Incidents[0]
		}
		out = append(out, v.systemView)
	}
	slices.SortFunc(out, func(a, b systemView) int {
		return cmp.Or(strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), strings.Compare(a.ID, b.ID))
	})
	return ok(map[string]any{"systems": out})
}

func (f *fleet) systemIDs() map[string]bool {
	ids := map[string]bool{}
	for id := range f.members {
		ids[id] = true
	}
	for id := range f.host {
		ids[id] = true
	}
	return ids
}

// getSystem also takes the ID of a consumer or a host, which older addresses
// of the console and links in messages carry.
func (s *Server) getSystem(c *call) (int, any, error) {
	f, _, err := s.certificateViews(c, false, false)
	if err != nil {
		return failed(err)
	}
	id := c.id()
	if ref, ok := f.system[id]; ok {
		id = ref.ID
	}
	for system, h := range f.host {
		if h.id == id {
			id = system
		}
	}
	if !f.systemIDs()[id] {
		return failed(store.ErrNotFound)
	}
	return ok(s.systemView(f, id))
}
