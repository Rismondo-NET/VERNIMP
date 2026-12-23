package installer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
)

func checkHealth(ctx context.Context, clk clock.Clock, a Answers, ca []byte, version string) (bool, error) {
	return checkUpdateHealth(ctx, clk, a, ca, version, "", false)
}

func checkUpdateHealth(ctx context.Context, clk clock.Clock, a Answers, ca []byte, version, instance string, pending bool) (bool, error) {
	result, err := verifiedHealth(ctx, clk, a, ca, version)
	if err != nil {
		return false, err
	}
	if instance != "" {
		if result.InstanceID != instance || result.UpdatePending != pending {
			return false, errors.New("HTTPS returned a different instance or update mode")
		}
		return result.UpdateDrained, nil
	}
	return *result.BootstrapRequired, nil
}

func parseCA(ca []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(ca)
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 {
		return nil, errors.New("invalid installed CA certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !cert.IsCA {
		return nil, errors.New("invalid installed CA certificate")
	}
	return cert, nil
}

type healthAnswer struct {
	Status, Version, InternalCAFingerprint string
	BootstrapRequired                      *bool
	InstanceID                             string
	UpdatePending, UpdateDrained           bool
	ConsoleNamesWithoutCertificate         []string
	leaf                                   string // SHA-256 of the certificate the answer came with
}

// verifiedHealth asks the local listener for the server's health under the
// installed CA. The internal CA signs the console certificate only for the names
// it may sign, and a managed certificate of another CA answers for a name paired
// to it, so each allowed name is tried in turn until one is presented under the
// internal CA. Only a certificate that does not verify moves on to the next name.
func verifiedHealth(ctx context.Context, clk clock.Clock, a Answers, ca []byte, version string) (healthAnswer, error) {
	var result healthAnswer
	cert, err := parseCA(ca)
	if err != nil {
		return result, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	address, err := netip.ParseAddrPort(a.Listen)
	if err != nil {
		return result, errors.New("invalid listen address")
	}
	ip := address.Addr().String()
	private := address.Addr().IsPrivate() || address.Addr().IsLoopback()
	var refused error
	// The names can come from a file of the service account. However many it
	// lists and however slowly it answers, root does not wait longer than this.
	ctx, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	for _, name := range a.AllowedHosts {
		g := &netguard.Guard{}
		client := g.Client(netguard.Policy{Hosts: []string{ip}, AllowLoopback: true, PrivateOnly: private}, netguard.Options{
			TLS: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: name, Time: clk.Now}, Timeout: 2 * time.Second, DisableKeepAlives: true,
		})
		client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+a.Listen+"/api/v1/health", nil)
		if err != nil {
			return result, err
		}
		// Dial the selected local listener, but authenticate and address the console
		// by an allowed hostname. No DNS, proxy or redirect is involved.
		req.Host = net.JoinHostPort(name, strconv.Itoa(int(address.Port())))
		res, err := client.Do(req)
		if err != nil {
			var unverified *tls.CertificateVerificationError
			if !errors.As(err, &unverified) {
				return result, err
			}
			if refused == nil {
				refused = err
			}
			continue
		}
		defer res.Body.Close()
		if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 16<<10)).Decode(&result) != nil || result.Status != "ok" || result.Version != version || result.InternalCAFingerprint != digest(cert.Raw) || result.BootstrapRequired == nil {
			return result, errors.New("the verified HTTPS endpoint did not report the expected ready version and CA")
		}
		if res.TLS != nil && len(res.TLS.PeerCertificates) > 0 {
			result.leaf = digest(res.TLS.PeerCertificates[0].Raw)
		}
		return result, nil
	}
	if refused == nil {
		refused = errors.New("no console name to ask for")
	}
	return result, refused
}
