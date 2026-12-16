// Package sigv4 signs header-authenticated AWS requests.
package sigv4

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const algorithm = "AWS4-HMAC-SHA256"

// Credentials hold either a long-lived access key or a temporary session.
type Credentials struct {
	AccessKeyID     vault.Secret
	SecretAccessKey vault.Secret
	SessionToken    vault.Secret
}

// Sign authenticates the exact payload supplied to an HTTPS request. The
// caller is responsible for sending those same bytes and disallowing redirects.
func Sign(req *http.Request, payload []byte, region, service string, now time.Time, creds Credentials) error {
	if req == nil || req.URL == nil || req.URL.EscapedPath() != "/" {
		return errors.New("SigV4 requires a root request")
	}
	return sign(req, payload, region, service, now, creds)
}

var zonePath = regexp.MustCompile(`^/2013-04-01/hostedzone/Z[A-Z0-9]{1,31}(/rrset/?)?$`)

// SignRoute53 only signs the three hosted-zone operations used for DNS-01.
// These paths are unescaped ASCII, with no normalization or double encoding.
func SignRoute53(req *http.Request, payload []byte, now time.Time, creds Credentials) error {
	const host = "route53.amazonaws.com"
	if req == nil || req.URL == nil || req.URL.Host != host || req.Host != "" && req.Host != host ||
		req.URL.RawPath != "" || !zonePath.MatchString(req.URL.Path) ||
		!(req.Method == http.MethodGet && !strings.HasSuffix(req.URL.Path, "/") && len(payload) == 0 ||
			req.Method == http.MethodPost && strings.HasSuffix(req.URL.Path, "/rrset/") && req.URL.RawQuery == "" && len(payload) > 0) {
		return errors.New("SigV4 requires a Route 53 hosted zone request")
	}
	return sign(req, payload, "us-east-1", "route53", now, creds)
}

func sign(req *http.Request, payload []byte, region, service string, now time.Time, creds Credentials) error {
	if req.URL.Scheme != "https" || req.URL.Opaque != "" ||
		req.URL.User != nil || req.URL.Fragment != "" || now.IsZero() || region == "" || service == "" ||
		creds.AccessKeyID.IsZero() || creds.SecretAccessKey.IsZero() {
		return errors.New("SigV4 requires an HTTPS request, scope, clock and access key")
	}
	query, err := canonicalQuery(req.URL.RawQuery)
	if err != nil {
		return err
	}
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if host == "" {
		return errors.New("SigV4 requires a host")
	}
	if req.Header == nil {
		req.Header = make(http.Header)
	}
	stamp := now.UTC().Format("20060102T150405Z")
	day := stamp[:8]
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Del("X-Amz-Security-Token")
	if !creds.SessionToken.IsZero() {
		req.Header.Set("X-Amz-Security-Token", string(creds.SessionToken.Reveal()))
	}

	names := []string{"host", "x-amz-date"}
	for _, name := range []string{"content-type", "x-amz-content-sha256", "x-amz-security-token", "x-amz-target"} {
		if len(req.Header.Values(name)) != 0 {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var headers strings.Builder
	for _, name := range names {
		value := host
		if name != "host" {
			values := req.Header.Values(name)
			normalized := make([]string, len(values))
			for i, v := range values {
				normalized[i] = strings.Join(strings.Fields(v), " ")
			}
			value = strings.Join(normalized, ",")
		}
		headers.WriteString(name + ":" + value + "\n")
	}
	signed := strings.Join(names, ";")
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), query, headers.String(), signed, digest(payload)}, "\n")
	scope := strings.Join([]string{day, region, service, "aws4_request"}, "/")
	toSign := strings.Join([]string{algorithm, stamp, scope, digest([]byte(canonical))}, "\n")

	seed := append([]byte("AWS4"), creds.SecretAccessKey.Reveal()...)
	dateKey := mac(seed, day)
	regionKey := mac(dateKey, region)
	serviceKey := mac(regionKey, service)
	signingKey := mac(serviceKey, "aws4_request")
	signature := hex.EncodeToString(mac(signingKey, toSign))
	clear(seed)
	clear(dateKey)
	clear(regionKey)
	clear(serviceKey)
	clear(signingKey)
	req.Header.Set("Authorization", algorithm+" Credential="+string(creds.AccessKeyID.Reveal())+"/"+scope+
		", SignedHeaders="+signed+", Signature="+signature)
	return nil
}

func canonicalQuery(raw string) (string, error) {
	query, err := url.ParseQuery(raw)
	if err != nil {
		return "", errors.New("SigV4 cannot canonicalize the query")
	}
	encode := func(value string) string { return strings.ReplaceAll(url.QueryEscape(value), "+", "%20") }
	var pairs []string
	for name, values := range query {
		for _, value := range values {
			pairs = append(pairs, encode(name)+"="+encode(value))
		}
	}
	slices.Sort(pairs)
	return strings.Join(pairs, "&"), nil
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func mac(key []byte, message string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(message))
	return h.Sum(nil)
}
