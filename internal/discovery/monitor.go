package discovery

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ProbeHost canonicalizes an address or DNS name accepted by the scanner and monitor.
func ProbeHost(raw string) (string, bool) {
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() == "" {
		return ip.Unmap().String(), true
	}
	return host, validScanHost(host)
}

func ProbeProtocol(protocol string) bool {
	_, supported := negotiators[protocol]
	return supported
}

// MonitoredSighting accepts observations from completed network scans only.
// The claim copies the location, never the scan's old proof of what is served.
func MonitoredSighting(ctx context.Context, q store.Querier, id string) (Sighting, error) {
	x, err := GetSighting(ctx, q, id)
	if err == nil && (x.SourceID != NetworkSource || x.Presented == 0) {
		err = fmt.Errorf("%w: choose a served endpoint from a network scan", ErrInvalid)
	}
	return x, err
}

// ProbeEndpoint reuses the scanner's trust sources, TLS handshake and protocol
// negotiators. It reaches public addresses too: the endpoint was named by an
// administrator, and a scan was not. A list that an administrator saved empty,
// or that waits for a review, stops it. It performs no inventory writes;
// RecordProbe stores the result.
func (s *Service) ProbeEndpoint(ctx context.Context, host string, port int, protocol, sni string) (*Sighting, string, error) {
	t, err := s.trust(ctx)
	if err != nil {
		return nil, "", err
	}
	name := sni
	if name == "" {
		name = host
	}
	policy, err := s.NetworkPolicy(ctx, s.DB.SQL())
	if err != nil {
		return nil, "", err
	}
	if policy.stops() != "" {
		return nil, cause.DiscoveryScanRefused, nil
	}
	got := s.probeWithName(ctx, s.Guard.MonitorDialer(host, policy.Allowed, s.TenantNetworks), scanEndpoint{Host: host, ScanPort: ScanPort{Port: port, Protocol: protocol}}, t, name)
	if got.code == cause.DiscoveryScanRefused {
		got.code = cause.MonitorAddressRefused
	}
	return got.sighting, got.code, ctx.Err()
}

// RecordProbe adds what a monitored endpoint served to the inventory. An
// endpoint with its own TLS server name is a place of its own: a scan of the
// same address can see another certificate.
func (s *Service) RecordProbe(ctx context.Context, q store.Querier, x Sighting, sni string) error {
	x.SourceID = NetworkSource
	x.Place, x.SNI = probePlace(x.Host, x.Port, x.Protocol, sni)
	return recordSighting(ctx, q, &x)
}

// RecordNoAnswer notes that a monitored endpoint was asked and served nothing.
func (s *Service) RecordNoAnswer(ctx context.Context, q store.Querier, host string, port int, protocol, sni string) error {
	place, _ := probePlace(host, port, protocol, sni)
	return notServing(ctx, q, place, "")
}

func probePlace(host string, port int, protocol, sni string) (place, name string) {
	place = scanEndpoint{Host: host, ScanPort: ScanPort{Port: port, Protocol: protocol}}.place()
	if sni == "" || strings.EqualFold(sni, host) {
		return place, ""
	}
	return place + " (" + sni + ")", sni
}

// SightingOfProbe is the inventory record of a certificate that a monitored
// endpoint served, or "" when it was read before endpoints were recorded.
func SightingOfProbe(ctx context.Context, q store.Querier, host string, port int, protocol, sni, fingerprint string) (string, error) {
	place, _ := probePlace(host, port, protocol, sni)
	var id string
	err := q.QueryRowContext(ctx, `SELECT id FROM discovery_sightings WHERE source_id=? AND place=? AND fingerprint=?`,
		NetworkSource, place, fingerprint).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return id, err
}

func (f Facts) MonitorFindings(now time.Time, days int) []cause.Cause {
	return f.findings(now, days)
}

func postgresqlStartTLS(w io.Writer, r *bufio.Reader) error {
	const sslRequest = "\x00\x00\x00\x08\x04\xd2\x16\x2f"
	if err := send(w, sslRequest); err != nil {
		return err
	}
	answer, err := r.ReadByte()
	if err != nil {
		return err
	}
	if answer != 'S' {
		return errNegotiation
	}
	return nil
}

const (
	xmppStream = "http://etherx.jabber.org/streams"
	xmppTLS    = "urn:ietf:params:xml:ns:xmpp-tls"
)

func xmppStartTLS(w io.Writer, r *bufio.Reader, name string) error {
	name, ok := ProbeHost(name)
	if !ok {
		return errNegotiation
	}
	if err := send(w, "<stream:stream xmlns='jabber:client' xmlns:stream='"+xmppStream+"' to='"+name+"' version='1.0'>"); err != nil {
		return err
	}
	d := xml.NewDecoder(io.LimitReader(r, 4096))
	var features, offered, requested bool
	for range 128 {
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch v := t.(type) {
		case xml.StartElement:
			switch v.Name {
			case xml.Name{Space: xmppStream, Local: "features"}:
				features = true
			case xml.Name{Space: xmppTLS, Local: "starttls"}:
				offered = features
			case xml.Name{Space: xmppTLS, Local: "proceed"}:
				if requested {
					end, err := d.Token()
					if e, ok := end.(xml.EndElement); err == nil && ok && e.Name == v.Name {
						return nil
					}
				}
				return errNegotiation
			case xml.Name{Space: xmppTLS, Local: "failure"}:
				return errNegotiation
			}
		case xml.EndElement:
			if v.Name == (xml.Name{Space: xmppStream, Local: "features"}) {
				if !offered || requested {
					return errNegotiation
				}
				if err := send(w, "<starttls xmlns='"+xmppTLS+"'/>"); err != nil {
					return err
				}
				features, requested = false, true
			}
		}
	}
	return errNegotiation
}
