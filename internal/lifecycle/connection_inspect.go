package lifecycle

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

// ConnectionInspection deliberately has no credential or trust fields.
type ConnectionInspection struct {
	Adapter       string `json:"adapter"`
	Environment   string `json:"environment"`
	Host          string `json:"host"`
	Port          int    `json:"port"`
	AllowLoopback bool   `json:"allowLoopback"`
}

// ObservedCertificate is a candidate for manual comparison, never a grant of trust.
type ObservedCertificate struct {
	Host        string    `json:"host"`
	Port        int       `json:"port"`
	Fingerprint string    `json:"fingerprint"`
	SPKI        string    `json:"spki"`
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotAfter    time.Time `json:"notAfter"`
	ChainResult string    `json:"chainResult"`
	NameMatch   bool      `json:"nameMatch"`
	// DNSNames and SelfSigned describe the certificate for the person who
	// compares it. DNSNames is a bounded list.
	DNSNames   []string `json:"dnsNames"`
	SelfSigned bool     `json:"selfSigned"`
}

// InspectConnectionCertificate reads the TLS leaf for a proposed device.
// The same policy-checked address is used throughout. No API request follows.
func (a Acting) InspectConnectionCertificate(ctx context.Context, in ConnectionInspection) (ObservedCertificate, error) {
	var out ObservedCertificate
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return out, err
	}
	s := a.s
	adapter, err := s.Adapters.Get(in.Adapter)
	if err != nil {
		return out, invalid("choose a registered device type")
	}
	m := adapter.Manifest()
	if m.Connection != nil || m.Capabilities.InProcess || m.Capabilities.AsyncExternalActor {
		return out, invalid("this connection does not use a device management address")
	}
	if err := errors.Join(checkEnvironment(in.Environment), checkLoopback(in.Environment, in.AllowLoopback)); err != nil {
		return out, err
	}
	if !validHostName(in.Host) || strings.Contains(in.Host, "%") || in.Port < 1 || in.Port > 65535 {
		return out, invalid("enter a management host and an HTTPS port between 1 and 65535")
	}
	host := normalHost(in.Host)
	event := audit.Event{Actor: a.who.ID, Action: "connection_certificate.read.intended", ObjectType: "connection_profile",
		ObjectID: net.JoinHostPort(host, strconv.Itoa(in.Port)), Detail: map[string]any{"adapter": in.Adapter, "environment": in.Environment}}
	if err := s.Audit.Append(ctx, event); err != nil {
		return out, err
	}
	bounded, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// The same check as saving the connection, on one answer of the resolver:
	// the handshake goes to an address that was checked, and a refusal names
	// its rule without the addresses.
	var addrs []netip.Addr
	if addrs, err = s.Environments.ResolveDevice(bounded, s.Guard, in.Environment, host, in.AllowLoopback); err != nil {
		event.Detail["cause"] = cause.Of(err).Code
	} else if d := (&netguard.Guard{Resolver: checkedAnswer(addrs)}).Dialer(
		s.Environments.DevicePolicy(in.Environment, in.AllowLoopback)); d.Pin(bounded, host) != nil {
		// Not expected: the policy refused what it allowed a moment ago.
		err = fmt.Errorf("%w: the management host is not allowed for the %s environment", authz.ErrEnvironment, in.Environment)
	} else {
		p := tlsprobe.Prober{Now: s.Clock.Now}
		got := p.Probe(bounded, d, tlsprobe.Request{Host: host, Port: in.Port})
		if got.ServedLeafSPKI == "" {
			err = invalid("no HTTPS certificate was returned. Check the management host, port and TLS listener")
		} else {
			out = ObservedCertificate{Host: host, Port: in.Port, Fingerprint: got.ServedLeafFingerprint, SPKI: got.ServedLeafSPKI,
				Subject: got.SubjectCN, Issuer: got.IssuerCN, NotAfter: got.ServedNotAfter, ChainResult: got.ChainResult, NameMatch: got.NameMatch,
				DNSNames: []string{}, SelfSigned: got.SubjectCN != "" && got.SubjectCN == got.IssuerCN}
			if got.ServedNames != nil {
				out.DNSNames = append(out.DNSNames, got.ServedNames.DNSNames...)
			}
		}
	}
	event.Action, event.Outcome = "connection_certificate.read.outcome", audit.OutcomeOK
	if err != nil {
		event.Outcome = audit.OutcomeFailed
	} else {
		event.Detail["fingerprint"] = out.Fingerprint
	}
	if auditErr := s.Audit.Append(ctx, event); auditErr != nil {
		return ObservedCertificate{}, auditErr
	}
	return out, err
}

// checkedAnswer answers the one name with the addresses already checked, so
// that the handshake cannot use a second, different answer of the resolver.
type checkedAnswer []netip.Addr

func (a checkedAnswer) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return a, nil
}
