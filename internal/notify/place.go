package notify

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// placesNamed is how many services a message lists before it only counts.
const placesNamed = 3

// openPlaces names what a delivery did not reach and the host it is on, so that
// a message can be acted on without opening the console first. Both are empty
// for a target no agent reports for: its consumer already names the system.
func (s *Service) openPlaces(ctx context.Context, q store.Querier, deployment string) (services, host string, err error) {
	places, err := store.OpenPlaces(ctx, q, deployment)
	if err != nil {
		return "", "", err
	}
	var names []string
	for _, p := range places {
		host = p.Hostname
		names = append(names, shortText(s.Adapters.PlaceName(p.Adapter, adapters.Binding{Kind: p.Kind, Params: p.Params})))
	}
	if more := len(names) - placesNamed; more > 0 {
		names = append(names[:placesNamed], fmt.Sprintf("%d more", more))
	}
	if !validHost(host) {
		host = ""
	}
	return strings.Join(names, ", "), host, nil
}

// at puts the services and their host in front of what happened.
func at(services, host, sentence string) string {
	switch {
	case sentence == "" || host == "" && services == "":
		return sentence
	case host == "":
		return services + ": " + sentence
	case services == "":
		return host + ": " + sentence
	}
	return services + " on " + host + ": " + sentence
}

// shortText keeps a name an administrator typed on one line of a message.
func shortText(v string) string {
	v = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return ' '
	}, v)
	if r := []rune(v); len(r) > 120 {
		return string(r[:119]) + "…"
	}
	return v
}

// foundSummary is the sentence of an alert about a certificate found on the network.
func foundSummary(ev map[string]any, name, otherwise string) string {
	end, err := time.Parse(time.RFC3339, stringField(ev, "expires_at"))
	checked, err2 := time.Parse(time.RFC3339, stringField(ev, "checked_at"))
	places := shortText(stringField(ev, "places"))
	if err != nil || err2 != nil || places == "" {
		return otherwise
	}
	count, _ := ev["count"].(int)
	others, _ := ev["others"].(int)
	return cause.FoundSentence(name, date(end), ev["ended"] == true, date(checked), places, count, others)
}

// unmanagedSummary names what an alert about a certificate outside VERNIMP is
// about. An alert reopened from a stored message keeps the general sentence.
func unmanagedSummary(ev map[string]any, host, otherwise string) string {
	service, ended := shortText(stringField(ev, "service")), ev["ended"] == true
	end, err := time.Parse(time.RFC3339, stringField(ev, "expires_at"))
	if service == "" || err != nil {
		return otherwise
	}
	return cause.UnmanagedSentence(service, host, shortText(stringField(ev, "certificateName")), date(end), ended)
}
