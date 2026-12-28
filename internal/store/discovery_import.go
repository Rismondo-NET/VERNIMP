package store

import (
	"context"
	"errors"
	"strings"
)

const (
	DiscoveryImportExpired     = "expired"
	DiscoveryImportBelowPolicy = "below_policy"
)

var ErrDiscoveryImportPlacement = errors.New("restricted import may only be delivered to its original observed binding")

// DiscoveryBindingAt identifies the original serving binding only when the
// observation identifies exactly one existing pairing on the definition.
func DiscoveryBindingAt(ctx context.Context, q Querier, certificateID, host string, port int) (string, error) {
	if host == "" || port == 0 {
		return "", nil
	}
	rows, err := q.QueryContext(ctx, `SELECT `+bindCols+` FROM bindings WHERE certificate_id=?`, certificateID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	var id string
	for rows.Next() {
		binding, err := scanBinding(rows)
		if err != nil {
			return "", err
		}
		if !onlyObservedEndpoint(binding.Endpoints, host, port) {
			continue
		}
		if id != "" {
			return "", nil
		}
		id = binding.ID
	}
	return id, rows.Err()
}

func onlyObservedEndpoint(endpoints []Endpoint, host string, port int) bool {
	if len(endpoints) != 1 {
		return false
	}
	e := endpoints[0]
	return strings.EqualFold(e.Host, host) && e.Port == port && (e.SNI == "" || strings.EqualFold(e.SNI, host))
}

// importSeenAt is where the certificate of an imported version was found. The
// host is empty for one that was not imported or not found on a system.
func importSeenAt(ctx context.Context, q Querier, version string) (host string, port int, err error) {
	err = q.QueryRowContext(ctx, `SELECT s.host,s.port FROM discovery_imports i JOIN discovery_sightings s
		ON s.id=i.sighting_id WHERE i.version_id=? AND s.source_id='network_scan'`, version).Scan(&host, &port)
	return host, port, notFound(err)
}

// ImportedFrom says that version was taken over from the very place that b
// stands for, so that the place has it without a delivery.
func ImportedFrom(ctx context.Context, q Querier, version string, b Binding) (bool, error) {
	host, port, err := importSeenAt(ctx, q, version)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil && host != "" && onlyObservedEndpoint(b.Endpoints, host, port), err
}

// CheckImportedVersionPlacement verifies both the current pairing and a
// stored deployment plan, if there is one. An unpaired upload cannot name
// an original binding.
func CheckImportedVersionPlacement(ctx context.Context, q Querier, v Version, bindings []Binding, places []DeploymentBinding) error {
	if v.ImportRestriction == "" {
		return nil
	}
	if v.ImportBindingID == "" || len(bindings) != 1 || bindings[0].ID != v.ImportBindingID {
		return ErrDiscoveryImportPlacement
	}
	host, port, err := importSeenAt(ctx, q, v.ID)
	if err != nil {
		return err
	}
	if !onlyObservedEndpoint(bindings[0].Endpoints, host, port) {
		return ErrDiscoveryImportPlacement
	}
	for _, p := range places {
		if p.BindingID != v.ImportBindingID || !onlyObservedEndpoint(p.Endpoints, host, port) {
			return ErrDiscoveryImportPlacement
		}
	}
	return nil
}
