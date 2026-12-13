package awsacm

import (
	"context"
	"crypto/sha256"
	"encoding/xml"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/sigv4"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type cachedSession struct {
	material              [32]byte
	region, account, role string
	creds                 sigv4.Credentials
	refresh               time.Time
}

func (a *Adapter) session(ctx context.Context, t adapters.Target) (sigv4.Credentials, error) {
	cfg, err := a.CheckConnection(t.Config)
	if err != nil || t.Now == nil {
		return sigv4.Credentials{}, requestRefused()
	}
	now := t.Now()
	hash := sha256.Sum256(t.Token.Reveal())
	region, account, role := cfg[regionField], cfg[accountField], cfg[roleField]
	a.mu.Lock()
	cached := a.sessions[t.ProfileID]
	a.mu.Unlock()
	if t.ProfileID != "" && hash == cached.material && cached.region == region && cached.account == account && cached.role == role && now.Before(cached.refresh) {
		return cached.creds, nil
	}

	base, external, err := connectionCredentials(cfg, t.Token)
	if err != nil {
		return sigv4.Credentials{}, problem(remote.Terminal, "acm_authentication_failed", "The sealed AWS credential is missing or malformed.")
	}
	creds, refresh := base, now.Add(5*time.Minute)
	if role != "" {
		form := url.Values{"RoleArn": {role}, "RoleSessionName": {"VERNIMP"}}
		if external != "" {
			form.Set("ExternalId", external)
		}
		var response struct {
			XMLName     xml.Name `xml:"AssumeRoleResponse"`
			Credentials struct {
				ID         string `xml:"AccessKeyId"`
				Key        string `xml:"SecretAccessKey"`
				Session    string `xml:"SessionToken"`
				Expiration time.Time
			} `xml:"AssumeRoleResult>Credentials"`
		}
		err := sts(ctx, t, assumeRole, form, base, &response)
		base.AccessKeyID.Zero()
		base.SecretAccessKey.Zero()
		base.SessionToken.Zero()
		if err != nil {
			return sigv4.Credentials{}, err
		}
		r := response.Credentials
		if !accessKeyPattern.MatchString(r.ID) || r.Key == "" || !visible(r.Key) || r.Session == "" || !visible(r.Session) ||
			!r.Expiration.After(now.Add(time.Minute)) {
			return sigv4.Credentials{}, badResponse()
		}
		creds = sigv4.Credentials{AccessKeyID: vault.SecretString(r.ID), SecretAccessKey: vault.SecretString(r.Key), SessionToken: vault.SecretString(r.Session)}
		refresh = r.Expiration.Add(-time.Minute)
	}
	var response struct {
		XMLName xml.Name `xml:"GetCallerIdentityResponse"`
		Account string   `xml:"GetCallerIdentityResult>Account"`
		ARN     string   `xml:"GetCallerIdentityResult>Arn"`
	}
	if err := sts(ctx, t, callerIdentity, url.Values{}, creds, &response); err != nil {
		return sigv4.Credentials{}, err
	}
	if response.Account != account ||
		(!strings.HasPrefix(response.ARN, "arn:aws:iam::"+account+":") && !strings.HasPrefix(response.ARN, "arn:aws:sts::"+account+":")) {
		return sigv4.Credentials{}, problem(remote.Conflict, "acm_account_changed", "STS reported a different account than the ACM profile. Check the credentials and role before retrying.")
	}
	if t.ProfileID != "" {
		a.mu.Lock()
		for id, entry := range a.sessions {
			if !now.Before(entry.refresh) {
				delete(a.sessions, id)
			}
		}
		if a.sessions == nil {
			a.sessions = make(map[string]cachedSession)
		}
		a.sessions[t.ProfileID] = cachedSession{material: hash, region: region, account: account, role: role, creds: creds, refresh: refresh}
		a.mu.Unlock()
	}
	return creds, nil
}

func (a *Adapter) Identity(ctx context.Context, t adapters.Target) (string, error) {
	if _, err := a.session(ctx, t); err != nil {
		return "", err
	}
	return t.Config[accountField] + ":" + t.Config[regionField], nil
}
