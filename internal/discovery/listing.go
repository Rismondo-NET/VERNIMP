package discovery

import (
	"cmp"
	"context"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/listing"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// sightingList names the orders of the inventory. Match and findings are
// computed for each sighting, so this list is picked here and not in SQL.
func sightingList() listing.Table {
	return listing.Table{Columns: map[string]listing.Column{
		"seen": {}, "first": {}, "expires": {}, "match": {}, "findings": {},
		"name": {Text: true}, "place": {Text: true}, "issuer": {Text: true}, "key": {Text: true},
	}}
}

// ParseSightings reads the search, the order and the page of an inventory request.
func ParseSightings(values url.Values) (listing.Query, error) {
	return sightingList().Parse(values, "-seen")
}

// SightingPage is one page of an inventory search over every sighting.
type SightingPage struct {
	Items []Sighting
	// Total counts what matches, All every sighting.
	Total, All int
	Next       string
}

// SightingPage searches and sorts every sighting that meets the filter.
func (s *Service) SightingPage(ctx context.Context, f SightingFilter, ask listing.Query) (SightingPage, error) {
	var out SightingPage
	if err := s.DB.SQL().QueryRowContext(ctx, `SELECT count(*) FROM discovery_sightings WHERE json_extract(facts,'$.ctProblem') IS NULL`).Scan(&out.All); err != nil {
		return out, err
	}
	sources, err := s.Sources(ctx)
	if err != nil {
		return out, err
	}
	names := map[string]string{NetworkSource: "Network scan"}
	for _, source := range sources {
		if source.ID != NetworkSource {
			names[source.ID] = source.Name
		}
	}
	pick := listing.NewPicker[Sighting](sightingList(), ask)
	err = s.visitSightings(ctx, f, func(x Sighting) bool {
		text := strings.Join(append([]string{x.Host, x.Place, x.Issuer, x.KeyType, names[x.SourceID], x.Match.Status}, x.Names...), "\n")
		if ask.Finds(text, x.Serial+"\n"+x.Fingerprint+"\n"+x.SPKIFingerprint+"\n"+x.ID) {
			pick.Add(x.row, sightingOrder(x, ask.Sort(), names), x)
		}
		return true
	})
	if err != nil {
		return out, err
	}
	out.Items, out.Total, out.Next, err = pick.Page()
	return out, err
}

func sightingOrder(x Sighting, by string, names map[string]string) any {
	switch by {
	case "name":
		if len(x.Names) > 0 {
			return x.Names[0]
		}
		return cmp.Or(x.Host, x.Place)
	case "place":
		if x.SourceID != NetworkSource && x.SourceID != SSHSource {
			return names[x.SourceID]
		}
		return x.Place
	case "issuer":
		// By the short name the list shows. The full text orders issuers with the same one.
		if x.Issuer == "" {
			return ""
		}
		return issuerName(x.Issuer) + "\n" + x.Issuer
	case "key":
		return x.KeyType
	case "expires":
		return store.Ms(x.NotAfter)
	case "first":
		return store.Ms(x.FirstSeen)
	case "match":
		return int64(map[string]int{"matched": 0, "candidate": 1, "unmanaged": 2}[x.Match.Status])
	case "findings":
		return int64(len(x.Findings))
	default:
		return store.Ms(x.LastSeen)
	}
}
