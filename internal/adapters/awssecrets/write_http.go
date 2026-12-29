package awssecrets

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

var accessID = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)

func credentials(secret vault.Secret) (sigv4.Credentials, error) {
	var in struct {
		ID      string `json:"access_key_id"`
		Key     string `json:"secret_access_key"`
		Session string `json:"session_token"`
	}
	dec := json.NewDecoder(bytes.NewReader(secret.Reveal()))
	dec.DisallowUnknownFields()
	if secret.Len() > 32768 || dec.Decode(&in) != nil || dec.Decode(new(any)) != io.EOF ||
		!accessID.MatchString(in.ID) || in.Key == "" || len(in.Key) > 256 ||
		strings.IndexFunc(in.Key+in.Session, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return sigv4.Credentials{}, errors.New("supply JSON access_key_id and secret_access_key with optional session_token")
	}
	return sigv4.Credentials{AccessKeyID: vault.SecretString(in.ID), SecretAccessKey: vault.SecretString(in.Key), SessionToken: vault.SecretString(in.Session)}, nil
}

func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	var out struct {
		XMLName xml.Name `xml:"GetCallerIdentityResponse"`
		Account string   `xml:"GetCallerIdentityResult>Account"`
		ARN     string   `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := a.call(ctx, t, nil, &out); err != nil {
		return "", err
	}
	account := t.Config[accountField]
	if out.Account != account || (!strings.HasPrefix(out.ARN, "arn:aws:iam::"+account+":") && !strings.HasPrefix(out.ARN, "arn:aws:sts::"+account+":")) {
		return "", problem(remote.Conflict, cause.SecretsScope)
	}
	return account + ":" + t.Config[regionField], nil
}

type describe struct{ SecretId string }
type get struct {
	SecretId, VersionId string
	VersionStage        string `json:",omitempty"`
}
type put struct {
	SecretId, ClientRequestToken string
	SecretString                 wireSecret
	VersionStages                []string
}
type move struct {
	SecretId, VersionStage, MoveToVersionId string
	RemoveFromVersionId                     string `json:",omitempty"`
}

// Only these four Secrets Manager operations and the fixed STS query are signed.
func (a *Adapter) call(ctx context.Context, t adapters.Target, input, out any) error {
	cfg, err := a.CheckConnection(t.Config)
	if err != nil || cfg[regionField] != t.Config[regionField] || t.Now == nil || t.HTTP == nil {
		return problem(remote.Terminal, cause.SecretsScope)
	}
	var action, arn string
	switch in := input.(type) {
	case nil:
	case describe:
		action, arn = "DescribeSecret", in.SecretId
	case get:
		action, arn = "GetSecretValue", in.SecretId
	case put:
		action, arn = "PutSecretValue", in.SecretId
	case move:
		action, arn = "UpdateSecretVersionStage", in.SecretId
	default:
		return unsupported()
	}
	service, content := "sts", "application/x-www-form-urlencoded; charset=utf-8"
	payload := []byte("Action=GetCallerIdentity&Version=2011-06-15")
	if input != nil {
		if err := a.CheckTargetBinding(ctx, t, adapters.Binding{Kind: Kind, Params: map[string]string{ParamARN: arn}}); err != nil {
			return err
		}
		service, content = "secretsmanager", "application/x-amz-json-1.1"
		payload, err = json.Marshal(input)
		if err != nil {
			return unsupported()
		}
	}
	body := adapters.NewSensitiveRequestBody(payload)
	defer body.Close()
	host := service + "." + cfg[regionField] + domain
	origin := "https://" + host
	if t.FixedBaseURLs != nil {
		u, err := url.Parse(t.FixedBaseURLs[host])
		if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" || u.Path != "" || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || !net.ParseIP(u.Hostname()).IsLoopback() {
			return problem(remote.Terminal, cause.SecretsScope)
		}
		origin = u.String()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+"/", body)
	if err != nil {
		return problem(remote.Terminal, cause.SecretsScope)
	}
	req.Host, req.ContentLength = host, int64(len(payload))
	req.Header.Set("Content-Type", content)
	if action != "" {
		req.Header.Set("X-Amz-Target", "secretsmanager."+action)
	}
	creds, err := credentials(t.Token)
	if err != nil {
		return problem(remote.Terminal, cause.SecretsAuthentication)
	}
	err = sigv4.Sign(req, payload, cfg[regionField], service, t.Now(), creds)
	creds.AccessKeyID.Zero()
	creds.SecretAccessKey.Zero()
	creds.SessionToken.Zero()
	if err != nil {
		return problem(remote.Terminal, cause.SecretsAuthentication)
	}
	client := *t.HTTP
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	write := action == "PutSecretValue" || action == "UpdateSecretVersionStage"
	res, err := client.Do(req)
	if errors.Is(err, netguard.ErrRefused) {
		return problem(remote.Terminal, cause.SecretsScope)
	}
	if err != nil {
		return unanswered(write)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return status(t, res, host, service, write)
	}
	const limit = 512 << 10
	raw, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	defer clear(raw)
	if err != nil || len(raw) > limit {
		return unanswered(write)
	}
	if service == "sts" {
		err = xml.Unmarshal(raw, out)
	} else {
		err = json.Unmarshal(raw, out)
	}
	if err != nil {
		return unanswered(write)
	}
	return nil
}

func unanswered(write bool) error {
	if write {
		return problem(remote.Unknown, cause.SecretsUnconfirmed)
	}
	return problem(remote.Retryable, cause.SecretsUnavailable)
}

func status(t adapters.Target, res *http.Response, host, service string, write bool) error {
	var native struct {
		Type string `json:"__type"`
		Code string `xml:"Error>Code"`
	}
	body := io.LimitReader(res.Body, 8192)
	if service == "sts" {
		_ = xml.NewDecoder(body).Decode(&native)
	} else {
		_ = json.NewDecoder(body).Decode(&native)
	}
	code := native.Type
	if code == "" {
		code = native.Code
	}
	if _, suffix, ok := strings.Cut(code, "#"); ok {
		code = suffix
	}
	switch code {
	case "ThrottlingException", "Throttling":
		e := remote.Errorf(remote.RateLimited, "AWS throttled the request")
		e.Host, e.RetryAfter = net.JoinHostPort(host, "443"), remote.ParseRetryAfter(res.Header.Get("Retry-After"), t.Now())
		return cause.With(e, cause.DeviceRateLimited, nil)
	case "RequestExpired", "InvalidClientTokenId", "ExpiredTokenException", "UnrecognizedClientException", "InvalidSignatureException", "SignatureDoesNotMatch":
		return problem(remote.Unauthorized, cause.SecretsAuthentication)
	case "AccessDeniedException", "AccessDenied":
		return problem(remote.Terminal, cause.SecretsPermission)
	case "DecryptionFailure", "EncryptionFailure":
		return problem(remote.Terminal, cause.SecretsEncryption)
	case "ResourceNotFoundException":
		return problem(remote.Conflict, cause.SecretsMissing)
	case "InvalidRequestException":
		return problem(remote.Conflict, cause.SecretsInvalidRequest)
	case "ResourceExistsException", "InvalidParameterException":
		return problem(remote.Conflict, cause.SecretsChanged)
	}
	if res.StatusCode == http.StatusTooManyRequests {
		return cause.With(remote.FromStatus(res.StatusCode, res.Header.Get("Retry-After"), t.Now(), net.JoinHostPort(host, "443"), "AWS throttled the request", write), cause.DeviceRateLimited, nil)
	}
	if res.StatusCode >= 500 || res.StatusCode < 400 || res.StatusCode == http.StatusRequestTimeout {
		return unanswered(write)
	}
	return problem(remote.Terminal, cause.SecretsRefused)
}
