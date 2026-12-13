package awsacm

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
)

const (
	importCertificate   = "ImportCertificate"
	describeCertificate = "DescribeCertificate"
	getCertificate      = "GetCertificate"
	listCertificates    = "ListCertificates"
	listTags            = "ListTagsForCertificate"
	callerIdentity      = "GetCallerIdentity"
	assumeRole          = "AssumeRole"
	slotTag             = "vernimp:certificate-slot"
	awsJSON             = "application/x-amz-json-1.1"
	awsQuery            = "application/x-www-form-urlencoded; charset=utf-8"
	maxResponse         = 2 << 20
)

type tag struct{ Key, Value string }
type arnInput struct {
	ARN string `json:"CertificateArn"`
}
type listInput struct {
	MaxItems  int
	NextToken string `json:",omitempty"`
	Includes  struct {
		KeyTypes []string `json:"keyTypes"`
	}
}
type importInput struct {
	ARN              string `json:"CertificateArn,omitempty"`
	Certificate      []byte
	PrivateKey       []byte
	CertificateChain []byte `json:",omitempty"`
	Tags             []tag  `json:",omitempty"`
}

func acmHost(t adapters.Target) string { return "acm." + t.Config[regionField] + domain }
func stsHost(t adapters.Target) string { return "sts." + t.Config[regionField] + domain }

// allowACM and allowSTS are the entire AWS request surface. All certificate
// writes use the root AWS JSON endpoint and the closed ImportCertificate body.
func allowACM(t adapters.Target, host, method, path, operation string, input any) bool {
	if !commercialRegion(t.Config[regionField]) || host != acmHost(t) || method != http.MethodPost || path != "/" {
		return false
	}
	switch operation {
	case importCertificate:
		body, ok := input.(importInput)
		if !ok || len(body.Certificate) == 0 || len(body.PrivateKey) == 0 || len(body.PrivateKey) > 5120 {
			return false
		}
		if body.ARN != "" {
			return scopedARN(t, body.ARN) && len(body.Tags) == 0
		}
		return len(body.Tags) == 1 && body.Tags[0].Key == slotTag && len(body.Tags[0].Value) > 0 && len(body.Tags[0].Value) <= 256
	case describeCertificate, getCertificate, listTags:
		body, ok := input.(arnInput)
		return ok && scopedARN(t, body.ARN)
	case listCertificates:
		body, ok := input.(listInput)
		return ok && body.MaxItems == 100 && len(body.NextToken) <= 4096
	default:
		return false
	}
}

func allowSTS(t adapters.Target, host, operation string, fields url.Values) bool {
	if !commercialRegion(t.Config[regionField]) || host != stsHost(t) ||
		len(fields["Action"]) != 1 || fields.Get("Action") != operation ||
		len(fields["Version"]) != 1 || fields.Get("Version") != "2011-06-15" {
		return false
	}
	switch operation {
	case callerIdentity:
		return len(fields) == 2
	case assumeRole:
		role := t.Config[roleField]
		if role == "" || len(fields["RoleArn"]) != 1 || fields.Get("RoleArn") != role ||
			len(fields["RoleSessionName"]) != 1 || fields.Get("RoleSessionName") != "VERNIMP" {
			return false
		}
		return len(fields) == 4 || (len(fields) == 5 && len(fields["ExternalId"]) == 1 && validExternalID(fields.Get("ExternalId")))
	default:
		return false
	}
}

func requestRefused() error {
	return problem(remote.Terminal, "acm_request_refused", "The AWS request falls outside the adapter allowlist.")
}

func origin(t adapters.Target, host string) (*url.URL, error) {
	if t.FixedBaseURLs == nil {
		return &url.URL{Scheme: "https", Host: host, Path: "/"}, nil
	}
	u, err := url.Parse(t.FixedBaseURLs[host])
	if err != nil || u.Scheme != "https" || u.Opaque != "" || u.User != nil || u.Path != "" ||
		u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || !net.ParseIP(u.Hostname()).IsLoopback() {
		return nil, requestRefused()
	}
	u.Path = "/"
	return u, nil
}

func awsCall(ctx context.Context, t adapters.Target, host, service, action, contentType string, payload []byte, creds sigv4.Credentials) ([]byte, error) {
	body := adapters.NewSensitiveRequestBody(payload)
	defer body.Close()
	if t.HTTP == nil || t.Now == nil {
		return nil, requestRefused()
	}
	u, err := origin(t, host)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), body)
	if err != nil {
		return nil, requestRefused()
	}
	req.Host, req.ContentLength = host, int64(len(payload))
	req.Header.Set("Content-Type", contentType)
	if service == "acm" {
		req.Header.Set("X-Amz-Target", "CertificateManager."+action)
	}
	if err := sigv4.Sign(req, payload, t.Config[regionField], service, t.Now(), creds); err != nil {
		return nil, problem(remote.Terminal, "acm_authentication_failed", "The AWS request could not be signed with the configured access key.")
	}
	client := *t.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := client.Do(req)
	write := action == importCertificate
	if err != nil {
		if errors.Is(err, netguard.ErrRefused) {
			return nil, requestRefused()
		}
		return nil, unanswered(write)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, awsStatus(t, host, service, res, write)
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return nil, unanswered(write)
	}
	return raw, nil
}

func unanswered(write bool) error {
	if write {
		return problem(remote.Unknown, "acm_import_unconfirmed", "The ACM import answer could not be read. VERNIMP will check the selection before doing anything else.")
	}
	return problem(remote.Retryable, "acm_unavailable", "AWS did not answer the read or sign-in.")
}

func awsStatus(t adapters.Target, host, service string, res *http.Response, write bool) error {
	// No response message, request body, authorization header, raw ARN or token
	// is allowed into the error. Only recognize fixed documented code values.
	var native string
	if service == "sts" {
		var out struct {
			Code string `xml:"Error>Code"`
		}
		if xml.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&out) == nil {
			native = out.Code
		}
	} else {
		var out struct {
			Type string `json:"__type"`
			Code string `json:"code"`
		}
		if json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&out) == nil {
			native = out.Type
			if native == "" {
				native = out.Code
			}
			if _, after, ok := strings.Cut(native, "#"); ok {
				native = after
			}
		}
	}
	msg, code := "AWS refused the certificate operation", "acm_operation_refused"
	e := remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), t.Now(), net.JoinHostPort(host, "443"), msg, write)
	switch native {
	case "Throttling", "ThrottlingException", "TooManyRequestsException", "LimitExceededException":
		if native == "LimitExceededException" && res.StatusCode != http.StatusTooManyRequests {
			break // ACM quota exhaustion is not a request-rate refusal.
		}
		e.Kind, e.RetryAfter = remote.RateLimited, remote.ParseRetryAfter(res.Header.Get("Retry-After"), t.Now())
	case "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "UnrecognizedClientException", "SignatureDoesNotMatch", "InvalidSignatureException", "InvalidSignature":
		e.Kind, code = remote.Unauthorized, "acm_authentication_failed"
		e.Msg = "AWS rejected the signing credentials. Check the access key, session expiry and server clock."
	case "ResourceNotFoundException":
		if !write {
			e.Kind, code = remote.Retryable, "acm_arn_missing"
			e.Msg = "ACM could not find the recorded ARN. Review it in AWS before changing the binding."
		}
	case "RequestTimeout", "RequestTimeoutException", "InternalFailure", "InternalServerError":
		if write {
			e.Kind = remote.Unknown
		}
	}
	switch {
	case e.Kind == remote.RateLimited:
		code = cause.DeviceRateLimited
		e.Msg = "AWS throttled the request. VERNIMP will wait before trying again."
	case e.Kind == remote.Unknown || (write && res.StatusCode >= 200 && res.StatusCode < 400):
		e.Kind, code = remote.Unknown, "acm_import_unconfirmed"
	case e.Kind == remote.Unauthorized && code != "acm_authentication_failed":
		e.Kind, code = remote.Terminal, "acm_permission_denied"
		e.Msg = "AWS refused access. Check the ACM permissions or the STS role trust policy."
	}
	return cause.With(e, code, map[string]any{"httpStatus": res.StatusCode})
}

func (a *Adapter) acm(ctx context.Context, t adapters.Target, operation string, input, out any) error {
	host := acmHost(t)
	if !allowACM(t, host, http.MethodPost, "/", operation, input) {
		return requestRefused()
	}
	creds, err := a.session(ctx, t)
	if err != nil {
		return err
	}
	payload, err := json.Marshal(input)
	if err != nil {
		return requestRefused()
	}
	raw, err := awsCall(ctx, t, host, "acm", operation, awsJSON, payload, creds)
	if err != nil {
		if remote.KindOf(err) == remote.Unauthorized {
			a.mu.Lock()
			delete(a.sessions, t.ProfileID)
			a.mu.Unlock()
		}
		return err
	}
	defer clear(raw)
	if json.Unmarshal(raw, out) != nil {
		if operation == importCertificate {
			return unanswered(true)
		}
		return badResponse()
	}
	return nil
}

func sts(ctx context.Context, t adapters.Target, operation string, fields url.Values, creds sigv4.Credentials, out any) error {
	fields.Set("Action", operation)
	fields.Set("Version", "2011-06-15")
	host := stsHost(t)
	if !allowSTS(t, host, operation, fields) {
		return requestRefused()
	}
	raw, err := awsCall(ctx, t, host, "sts", operation, awsQuery, []byte(fields.Encode()), creds)
	if err != nil {
		return err
	}
	defer clear(raw)
	if xml.Unmarshal(raw, out) != nil {
		return badResponse()
	}
	return nil
}
