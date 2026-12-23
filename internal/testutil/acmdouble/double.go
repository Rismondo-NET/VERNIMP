// Package acmdouble serves loopback ACM and STS endpoints that verify SigV4.
package acmdouble

import (
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	Account    = "111122223333"
	Region     = "us-east-1"
	ACMHost    = "acm." + Region + ".amazonaws.com"
	STSHost    = "sts." + Region + ".amazonaws.com"
	RoleARN    = "arn:aws:iam::" + Account + ":role/test-vernimp-role"
	InitialKey = "synthetic-acm-access-key-material"
	External   = "synthetic-acm-external-id"
	slotKey    = "vernimp:certificate-slot"
)

var (
	base    = credential{"TESTACMACCESSKEY0001", InitialKey, "synthetic-acm-source-session"}
	assumed = credential{"TESTASSUMEDACMKEY001", "synthetic-acm-assumed-key-material", "synthetic-acm-assumed-session"}
)

type Options struct {
	LoseAnswer      bool
	VisibilityDelay time.Duration
	NeverVisible    bool
	DropChain       bool // keeps only the leaf of an import
	FailReads       int  // reads that fail after an import that took effect
	DuplicateTag    bool
	ForeignTag      bool
	Throttled       bool
	DenyAuth        bool
	ReturnedARN     string
}

type tag struct{ Key, Value string }
type stored struct {
	leaf, previous *x509.Certificate
	chain          []byte
	oldChain       []byte // shown until the import is visible
	tags           []tag
	visible        time.Time
	hidden         bool
}

type Double struct {
	Origins                                            map[string]string
	Roots                                              *x509.CertPool
	clock                                              clock.Clock
	mu                                                 sync.Mutex
	options                                            Options
	certificates                                       map[string]stored
	failing                                            int
	sequence, imports, attempts, invalid, assumedCalls int
}

func Start(t *testing.T, clk clock.Clock, options Options) *Double {
	t.Helper()
	d := &Double{clock: clk, options: options, certificates: make(map[string]stored), Roots: x509.NewCertPool()}
	s := httptest.NewTLSServer(http.HandlerFunc(d.handle))
	t.Cleanup(s.Close)
	d.Roots.AddCert(s.Certificate())
	d.Origins = map[string]string{ACMHost: s.URL, STSHost: s.URL}
	return d
}

func Token(withRole bool) string {
	fields := map[string]string{"access_key_id": base.id, "secret_access_key": base.key, "session_token": base.session}
	if withRole {
		fields["external_id"] = External
	}
	b, _ := json.Marshal(fields)
	return string(b)
}

func (d *Double) Counts() (attempts, imports, invalidSignatures, assumes int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.attempts, d.imports, d.invalid, d.assumedCalls
}

func (d *Double) Configure(options Options) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.options = options
}

func (d *Double) Seed(leaf *x509.Certificate) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	arn := d.nextARN()
	d.certificates[arn] = stored{leaf: leaf}
	return arn
}

func (d *Double) Remove(arn string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.certificates, arn)
}

func (d *Double) SetSlotTag(arn, value string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cert := d.certificates[arn]
	cert.tags = nil
	if value != "" {
		cert.tags = []tag{{slotKey, value}}
	}
	d.certificates[arn] = cert
}

func (d *Double) Latest(arn string) *x509.Certificate {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.certificates[arn].leaf
}

func (d *Double) nextARN() string {
	d.sequence++
	return fmt.Sprintf("arn:aws:acm:%s:%s:certificate/00000000-0000-4000-8000-%012x", Region, Account, d.sequence)
}

func (d *Double) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	body, err := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	if err != nil {
		errorResponse(w, 400, "SerializationException")
		return
	}
	service := "acm"
	if r.Host == STSHost {
		service = "sts"
	}
	isAssumed := r.Header.Get("X-Amz-Security-Token") == assumed.session
	creds := base
	if isAssumed {
		creds = assumed
	}
	if !validSignature(r, body, service, d.clock.Now(), creds) {
		d.invalid++
		errorResponse(w, 403, "SignatureDoesNotMatch")
		return
	}
	if service == "sts" {
		d.sts(w, body, isAssumed)
		return
	}
	d.acm(w, r, body)
}

func (d *Double) sts(w http.ResponseWriter, body []byte, isAssumed bool) {
	w.Header().Set("Content-Type", "text/xml")
	form, err := url.ParseQuery(string(body))
	if d.options.DenyAuth || err != nil || form.Get("Version") != "2011-06-15" {
		w.WriteHeader(403)
		fmt.Fprintf(w, "<ErrorResponse><Error><Code>InvalidClientTokenId</Code><Message>%s</Message></Error></ErrorResponse>", InitialKey)
		return
	}
	switch form.Get("Action") {
	case "GetCallerIdentity":
		id := "arn:aws:iam::" + Account + ":user/vernimp-test"
		if isAssumed {
			id = "arn:aws:sts::" + Account + ":assumed-role/test-vernimp-role/VERNIMP"
		}
		fmt.Fprintf(w, "<GetCallerIdentityResponse><GetCallerIdentityResult><Account>%s</Account><Arn>%s</Arn></GetCallerIdentityResult></GetCallerIdentityResponse>", Account, id)
	case "AssumeRole":
		if form.Get("RoleArn") != RoleARN || form.Get("RoleSessionName") != "VERNIMP" || form.Get("ExternalId") != External || isAssumed {
			w.WriteHeader(403)
			fmt.Fprint(w, "<ErrorResponse><Error><Code>AccessDenied</Code></Error></ErrorResponse>")
			return
		}
		d.assumedCalls++
		fmt.Fprintf(w, "<AssumeRoleResponse><AssumeRoleResult><Credentials><AccessKeyId>%s</AccessKeyId><SecretAccessKey>%s</SecretAccessKey><SessionToken>%s</SessionToken><Expiration>%s</Expiration></Credentials></AssumeRoleResult></AssumeRoleResponse>",
			assumed.id, assumed.key, assumed.session, d.clock.Now().Add(time.Hour).UTC().Format(time.RFC3339))
	default:
		w.WriteHeader(400)
		fmt.Fprint(w, "<ErrorResponse><Error><Code>InvalidAction</Code></Error></ErrorResponse>")
	}
}

// ForgetChain removes the chain stored with one certificate.
func (d *Double) ForgetChain(arn string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	cert := d.certificates[arn]
	cert.chain = nil
	d.certificates[arn] = cert
}

// Reveal shows every import that was hidden so far.
func (d *Double) Reveal() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for arn, cert := range d.certificates {
		cert.hidden, cert.visible = false, time.Time{}
		d.certificates[arn] = cert
	}
}

func (d *Double) visible(cert stored) *x509.Certificate {
	if d.pending(cert) {
		return cert.previous
	}
	return cert.leaf
}

func (d *Double) pending(cert stored) bool {
	return cert.hidden || d.clock.Now().Before(cert.visible)
}

func (d *Double) acm(w http.ResponseWriter, r *http.Request, body []byte) {
	switch r.Header.Get("X-Amz-Target") {
	case "CertificateManager.ImportCertificate":
		d.importCert(w, body)
	case "CertificateManager.ListCertificates":
		list := make([]map[string]any, 0)
		for arn, item := range d.certificates {
			if leaf := d.visible(item); leaf != nil {
				list = append(list, map[string]any{"CertificateArn": arn, "Type": "IMPORTED", "DomainName": leaf.Subject.CommonName, "SubjectAlternativeNameSummaries": leaf.DNSNames, "NotAfter": leaf.NotAfter.Unix()})
			}
		}
		send(w, 200, map[string]any{"CertificateSummaryList": list})
	default:
		if d.failing > 0 {
			d.failing--
			errorResponse(w, 500, "InternalFailure")
			return
		}
		var in struct {
			ARN string `json:"CertificateArn"`
		}
		if json.Unmarshal(body, &in) != nil {
			errorResponse(w, 400, "SerializationException")
			return
		}
		item := d.certificates[in.ARN]
		leaf := d.visible(item)
		if leaf == nil {
			errorResponse(w, 400, "ResourceNotFoundException")
			return
		}
		switch r.Header.Get("X-Amz-Target") {
		case "CertificateManager.DescribeCertificate":
			send(w, 200, map[string]any{"Certificate": map[string]any{"CertificateArn": in.ARN, "Type": "IMPORTED", "Serial": leaf.SerialNumber.Text(16), "NotAfter": leaf.NotAfter.Unix()}})
		case "CertificateManager.GetCertificate":
			answer := map[string]any{"Certificate": string(pki.EncodeCertificatesPEM(leaf))}
			chain := item.chain
			if d.pending(item) {
				chain = item.oldChain
			}
			if len(chain) != 0 {
				answer["CertificateChain"] = string(chain)
			}
			send(w, 200, answer)
		case "CertificateManager.ListTagsForCertificate":
			send(w, 200, map[string]any{"Tags": append([]tag{}, item.tags...)})
		default:
			errorResponse(w, 400, "UnknownOperationException")
		}
	}
}

func (d *Double) importCert(w http.ResponseWriter, body []byte) {
	d.attempts++
	if d.options.Throttled {
		w.Header().Set("Retry-After", "1")
		errorResponse(w, 400, "ThrottlingException")
		return
	}
	var in struct {
		ARN                                       string `json:"CertificateArn"`
		Certificate, CertificateChain, PrivateKey []byte
		Tags                                      []tag
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil {
		errorResponse(w, 400, "SerializationException")
		return
	}
	leaf, err := pki.ParseCertificatesPEM(in.Certificate)
	key, keyErr := pki.ParsePKCS8(vault.NewSecret(in.PrivateKey))
	if err != nil || len(leaf) != 1 || keyErr != nil || pki.KeyMatchesCertificate(key, leaf[0]) != nil {
		errorResponse(w, 400, "InvalidParameterException")
		return
	}
	cert := stored{leaf: leaf[0], chain: in.CertificateChain, visible: d.clock.Now().Add(d.options.VisibilityDelay), hidden: d.options.NeverVisible}
	if in.ARN == "" {
		if len(in.Tags) != 1 || in.Tags[0].Key != slotKey || in.Tags[0].Value == "" {
			errorResponse(w, 400, "InvalidTagException")
			return
		}
		in.ARN, cert.tags = d.nextARN(), in.Tags
		if d.options.DuplicateTag {
			d.certificates[d.nextARN()] = stored{leaf: leaf[0], tags: in.Tags}
		}
		if d.options.ForeignTag {
			_, rest, _ := strings.Cut(in.Tags[0].Value, "/")
			d.certificates[d.nextARN()] = stored{leaf: leaf[0], tags: []tag{{slotKey, "inst_foreign/" + rest}}}
		}
	} else {
		before, exists := d.certificates[in.ARN]
		if !exists || len(in.Tags) != 0 {
			errorResponse(w, 400, "ResourceNotFoundException")
			return
		}
		cert.previous, cert.oldChain, cert.tags = before.leaf, before.chain, before.tags
		if d.pending(before) {
			cert.oldChain = before.oldChain // what is shown stays the same
		}
	}
	if d.options.DropChain {
		cert.chain = nil
	}
	d.certificates[in.ARN] = cert
	d.failing = d.options.FailReads
	d.imports++
	if d.options.LoseAnswer {
		if hijacker, ok := w.(http.Hijacker); ok {
			if conn, _, err := hijacker.Hijack(); err == nil {
				conn.Close()
				return
			}
		}
		errorResponse(w, 500, "InternalFailure")
		return
	}
	returned := in.ARN
	if d.options.ReturnedARN != "" {
		returned = d.options.ReturnedARN
	}
	send(w, 200, map[string]string{"CertificateArn": returned})
}

func errorResponse(w http.ResponseWriter, status int, code string) {
	send(w, status, map[string]string{"__type": code, "message": "refused " + InitialKey})
}

func send(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/x-amz-json-1.1")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
