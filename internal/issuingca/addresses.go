package issuingca

import (
	"bytes"
	"context"
	"crypto/x509"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// AddressTest names a publication or the certificate in the activation review.
// Neither the caller nor a redirect can choose a destination.
type AddressTest struct {
	Generation       int    `json:"generation"`
	DraftFingerprint string `json:"draftFingerprint,omitempty"`
}

type AddressResult struct {
	URL     string `json:"url"`
	State   string `json:"state"`
	Message string `json:"message"`
}

type AddressReport struct {
	Generation int           `json:"generation"`
	TestedAt   time.Time     `json:"testedAt"`
	Issuer     AddressResult `json:"issuer"`
	CRL        AddressResult `json:"crl"`
	CRLNumber  int64         `json:"crlNumber,omitempty"`
}

type addressTarget struct {
	store.IssuingCAGeneration
	csr []byte
}

// Before activation only the reviewed certificate exists. For a subordinate
// the review holds its fingerprint and the saved request holds the URLs.
func (a *Authority) testGeneration(ctx context.Context, id string, in AddressTest, needList bool) (addressTarget, error) {
	q := a.DB.SQL()
	g := addressTarget{IssuingCAGeneration: newGeneration(id, in.Generation, "")}
	if in.DraftFingerprint == "" {
		// Only load the local list once there is a response to compare.
		err := q.QueryRowContext(ctx, `SELECT issuer_url,crl_url,cert_der,CASE WHEN ? THEN crl_der END,crl_number
			FROM issuing_ca_generations WHERE ca_profile_id=? AND generation=? AND (active=1 OR serve_until_ms>?)`,
			needList, id, in.Generation, store.Ms(a.Clock.Now())).Scan(&g.IssuerURL, &g.CRLURL, &g.CertDER, &g.CRLDER, &g.CRLNumber)
		if errors.Is(err, sql.ErrNoRows) {
			return g, store.ErrNotFound
		}
		return g, err
	}

	kind, err := store.IssuingCAKind(ctx, q, id)
	if err != nil {
		return g, err
	}
	if kind == store.IssuingRoot {
		draft, err := store.GetIssuingCARootDraft(ctx, q, id)
		if err != nil {
			return g, err
		}
		cert, err := x509.ParseCertificate(draft.CertDER)
		if err != nil {
			return g, err
		}
		if draft.Generation != in.Generation || pki.Fingerprint(cert) != in.DraftFingerprint {
			return g, ErrActivationDraft
		}
		g.IssuerURL, g.CRLURL, g.CertDER = draft.IssuerURL, draft.CRLURL, draft.CertDER
		return g, nil
	}
	request, err := store.GetIssuingCARequest(ctx, q, id)
	if err != nil {
		return g, err
	}
	// A signed request also stays on file after activation.
	var active int
	if err := q.QueryRowContext(ctx, `SELECT COALESCE(MAX(generation),0) FROM issuing_ca_generations
		WHERE ca_profile_id=? AND active=1`, id).Scan(&active); err != nil {
		return g, err
	}
	if request.Generation != in.Generation || request.Generation != active+1 {
		return g, ErrActivationDraft
	}
	g.csr = request.CSR
	g.IssuerURL, g.CRLURL = a.resolvePublicationURLs(g.ID, Policy{IssuerURL: request.IssuerURL, CRLURL: request.CRLURL})
	return g, nil
}

func (a *Authority) TestAddresses(ctx context.Context, guard *netguard.Guard, actor, id string, in AddressTest) (AddressReport, error) {
	var report AddressReport
	ca, err := store.GetCAProfile(ctx, a.DB.SQL(), id)
	if err != nil {
		return report, err
	}
	if in.DraftFingerprint != "" && !ca.Retired.IsZero() {
		return report, ErrActivationDraft
	}
	g, err := a.testGeneration(ctx, id, in, false)
	if err != nil {
		return report, err
	}
	event := audit.Event{Actor: actor, Action: "issuing_ca.address_test.intended", ObjectType: "ca_profile", ObjectID: id,
		Detail: map[string]any{"generation": in.Generation, "draft": in.DraftFingerprint != ""}}
	if err := a.Audit.Append(ctx, event); err != nil {
		return report, err
	}

	// One dialer pins a common name for both files. A second name must pass
	// all the same checks, including the current tenant and environment lists.
	client := guard.Client(a.Environments.DevicePolicy(ca.Environment, false), netguard.Options{
		Timeout: 5 * time.Second, DisableKeepAlives: true,
	})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	draft := in.DraftFingerprint != ""
	ownIssuer, ownList := a.resolvePublicationURLs(g.ID, Policy{})
	// Finish the immutable certificate comparison before fetching the list.
	// Never retain a certificate response while waiting for the second file.
	reader := addressReader{client, ca.Environment, draft}
	report.Issuer, err = a.checkIssuer(ctx, reader, g, in.DraftFingerprint, ownIssuer)
	var list []byte
	if err == nil {
		report.CRL, list = reader.read(ctx, g.CRLURL, ownList, true)
	}
	report.Generation, report.TestedAt = g.Generation, a.Clock.Now()

	// A scheduled refresh or an activation could have run during the reads.
	if err == nil {
		var latest addressTarget
		latest, err = a.testGeneration(ctx, id, in, report.CRL.State == "")
		if err == nil && (latest.CRLURL != g.CRLURL || latest.IssuerURL != g.IssuerURL || !bytes.Equal(latest.csr, g.csr)) {
			err = ErrActivationDraft
		}
		if err == nil {
			a.compareList(&report, latest.IssuingCAGeneration, list)
		}
	}
	event.Action, event.Outcome = "issuing_ca.address_test.outcome", audit.OutcomeFailed
	if err == nil {
		event.Detail["issuer"], event.Detail["crl"] = report.Issuer.State, report.CRL.State
		// A preview records completion and the observed states. There is
		// no publication to require until activation signs the first list.
		if draft || report.Issuer.State == "current" && report.CRL.State == "current" {
			event.Outcome = audit.OutcomeOK
		}
	}
	return report, errors.Join(err, a.Audit.Append(context.WithoutCancel(ctx), event))
}

func (a *Authority) checkIssuer(ctx context.Context, reader addressReader, g addressTarget, fingerprint, own string) (AddressResult, error) {
	result, cert := reader.read(ctx, g.IssuerURL, own, false)
	if result.State != "" {
		return result, nil
	}
	matches := bytes.Equal(cert, g.CertDER)
	if len(g.csr) != 0 {
		// The fingerprint comes from the caller. Also require the key in
		// this generation's stored certificate request.
		csr, err := x509.ParseCertificateRequest(g.csr)
		if err != nil {
			return result, err
		}
		got, err := x509.ParseCertificate(cert)
		matches = err == nil && got.IsCA && pki.Fingerprint(got) == fingerprint &&
			bytes.Equal(got.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo)
	}
	if matches {
		result.set("current", "The certificate matches this generation.")
		return result, nil
	}
	var older bool
	err := a.DB.SQL().QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM issuing_ca_generations
		WHERE ca_profile_id=? AND generation<? AND cert_der=?)`, g.CAProfileID, g.Generation, cert).Scan(&older)
	if older {
		result.set("older", "This certificate belongs to an earlier generation. Publish this generation’s certificate here.")
	} else {
		result.set("different", "The bytes differ. Check the path and publish this generation’s certificate in DER format.")
	}
	return result, err
}

func (a *Authority) compareList(report *AddressReport, g store.IssuingCAGeneration, list []byte) {
	report.CRLNumber = g.CRLNumber
	if report.CRL.State == "" {
		switch {
		case bytes.Equal(list, g.CRLDER):
			report.CRL.set("current", "The bytes match the list on this server.")
		case olderList(g, list):
			report.CRL.set("older", "This CA signed an earlier list. Copy the latest list here and refresh any cached copy.")
		default:
			report.CRL.set("different", "The bytes differ. Check the path and publish this generation’s revocation list in DER format.")
		}
	}
	if a.Environments.Restricted() {
		// Do not disclose results of lookups or responses on the provider's network.
		for _, result := range []*AddressResult{&report.Issuer, &report.CRL} {
			if result.State != "current" {
				result.set("unconfirmed", "Ask the platform administrator to check the HTTP address from another computer on the network that uses the certificates.")
			}
		}
	}
}

func olderList(g store.IssuingCAGeneration, der []byte) bool {
	list, err := x509.ParseRevocationList(der)
	if err != nil || !bytes.Equal(list.Raw, der) || list.Number == nil || list.Number.Sign() < 0 ||
		list.Number.Cmp(big.NewInt(g.CRLNumber)) >= 0 {
		return false
	}
	issuer, err := x509.ParseCertificate(g.CertDER)
	return err == nil && bytes.Equal(list.RawIssuer, issuer.RawSubject) && list.CheckSignatureFrom(issuer) == nil
}

func (r *AddressResult) set(state, message string) {
	r.State, r.Message = state, message
}

const maxAddressFile = 8 << 20

type addressReader struct {
	client      *http.Client
	environment string
	draft       bool
}

func (r addressReader) read(ctx context.Context, address, suggested string, list bool) (AddressResult, []byte) {
	result := AddressResult{URL: address}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil || !validPublicationURL(address) {
		result.set("blocked", "No request was sent. Check the CA’s publication settings for a plain HTTP URL with a path.")
		return result, nil
	}
	req.Header.Set("Accept-Encoding", "identity")
	resp, err := r.client.Do(req)
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			result.set("blocked", "VERNIMP’s outbound rules blocked the request. No HTTP request was sent. "+addressRefusal(err, r.environment, address == suggested))
		} else {
			result.set("unanswered", addressFailure(err))
		}
		return result, nil
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 300 && resp.StatusCode < 400:
		redirect := "redirects the request"
		if target, err := resp.Location(); err == nil && target.Scheme == "https" {
			redirect = "redirects to HTTPS"
		}
		result.set("different", fmt.Sprintf("HTTP %d %s. Serve the file directly over HTTP at this address.", resp.StatusCode, redirect))
		return result, nil
	case r.draft && resp.StatusCode == http.StatusNotFound:
		result.set("different", "HTTP 404. This file may be missing until activation. Test again afterwards.")
		return result, nil
	case resp.StatusCode != http.StatusOK:
		result.set("different", fmt.Sprintf("HTTP %d. Check the exact path and allow access to the file without signing in.", resp.StatusCode))
		return result, nil
	case len(resp.Header.Values("Content-Encoding")) != 0:
		result.set("different", "The server returned a Content-Encoding header. Serve the original DER file without compression or other encoding.")
		return result, nil
	case r.draft && list:
		result.set("different", "The address answered. Activation creates the first list for this generation. Test again afterwards.")
		return result, nil
	}
	const tooLarge = "The response exceeds the 8 MiB test limit. Check the file at this address from another computer."
	if resp.ContentLength > maxAddressFile {
		result.set("different", tooLarge)
		return result, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxAddressFile+1))
	if err != nil {
		result.set("unanswered", addressFailure(err))
		return result, nil
	}
	if len(data) > maxAddressFile {
		result.set("different", tooLarge)
		return result, nil
	}
	return result, data
}

func addressRefusal(err error, environment string, suggested bool) string {
	switch {
	case suggested:
		return "This server can’t test its own address. Check it over HTTP from another computer."
	case errors.Is(err, netguard.ErrTenantNetwork):
		return "Ask the platform administrator to check the address from another computer."
	case errors.Is(err, netguard.ErrBlockedAddress):
		return "The address list cannot override this block. Check DNS and test from another computer."
	case errors.Is(err, netguard.ErrAddressOutside):
		return "An IP address is outside the " + environment + " list. Review Settings → Device addresses. Adding it also allows device connections."
	case errors.Is(err, netguard.ErrPrivateOnly):
		return "Lab addresses must be private. Check DNS and test from another computer."
	default:
		return "Review Settings → Device addresses and test again. Changes also affect device connections."
	}
}

func addressFailure(err error) string {
	var network net.Error
	var dns *net.DNSError
	switch {
	case errors.As(err, &network) && network.Timeout():
		return "The HTTP request timed out. Check the publication server and the network path, then test again."
	case errors.As(err, &dns):
		return "DNS lookup failed. Check that this server can resolve the name."
	default:
		return "The server could not read the file. Check DNS, the HTTP port and the network path, then test again."
	}
}
