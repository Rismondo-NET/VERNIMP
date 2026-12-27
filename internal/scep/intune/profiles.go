package intune

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"path"
	"strings"
)

// ProfilesPermission is the application permission that reading the
// certificate profiles needs. Validation works without it.
const ProfilesPermission = "DeviceManagementConfiguration.Read.All"

// StepProfiles is the step in which Graph lists the profiles of Intune.
const StepProfiles = "profiles"

const (
	// Only the beta version documents the types of SCEP certificate profiles.
	graphVersion = "/beta/"
	profilesPath = graphVersion + "deviceManagement/deviceConfigurations"

	// The list holds every configuration profile of the tenant with all its
	// settings, so a page can be long.
	maxProfilePage  = 8 << 20
	maxProfilePages = 200
)

// Why a list was given up. A list with a gap is never returned.
var (
	ErrForeignPage = errors.New("intune: the next page is outside Microsoft Graph")
	ErrTooMany     = errors.New("intune: the list does not end")
	ErrTooLarge    = errors.New("intune: the answer is too large")
)

// CertificateProfile is a SCEP certificate profile of Intune, as Graph sent it.
type CertificateProfile struct {
	ID, Name string
	// Type is the @odata.type. Platform is empty for one that is not known.
	Type, Platform string
	// Format is the name in the enum of the platform, FormatName that name in
	// words, and Custom the text that counts with the format custom.
	Format, FormatName, Custom string
	// Store is user or machine.
	Store string
	// URLs are the SCEP servers that the devices ask.
	URLs []string
}

// CertificateProfiles reads all SCEP certificate profiles of the tenant. It
// changes nothing. It signs in anew, because a token from before the permission
// was granted does not have it, and keeps that token away from those of the
// validation.
func (c *Client) CertificateProfiles(ctx context.Context, app App) ([]CertificateProfile, error) {
	held, err := c.signIn(ctx, app, graphScope)
	if err != nil {
		return nil, err
	}
	defer held.value.Zero()
	var out []CertificateProfile
	next, seen := &url.URL{Scheme: "https", Host: graphHost, Path: profilesPath}, map[string]bool{}
	for next != nil {
		if seen[next.String()] || len(seen) == maxProfilePages {
			return nil, &Unavailable{Step: StepProfiles, Status: http.StatusOK, err: ErrTooMany}
		}
		seen[next.String()] = true
		status, data, err := c.fetch(ctx, http.MethodGet, next, held.value, "", nil, maxProfilePage)
		if err != nil || status != http.StatusOK {
			return nil, &Unavailable{Step: StepProfiles, Setup: status == http.StatusUnauthorized || status == http.StatusForbidden, Status: status, err: err}
		}
		var page struct {
			Value *[]json.RawMessage `json:"value"`
			Next  string             `json:"@odata.nextLink"`
		}
		if json.Unmarshal(data, &page) != nil || page.Value == nil {
			return nil, &Unavailable{Step: StepProfiles, Status: status}
		}
		for _, raw := range *page.Value {
			if p, ok := certificateProfile(raw); ok {
				out = append(out, p)
			}
		}
		if next, err = nextPage(page.Next); err != nil {
			return nil, &Unavailable{Step: StepProfiles, Status: status, err: err}
		}
	}
	return out, nil
}

// nextPage keeps the token inside Graph and its version, whatever the answer
// says.
func nextPage(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, graphHost) || u.User != nil || u.Fragment != "" ||
		!strings.HasPrefix(u.Path, graphVersion) || path.Clean(u.Path) != u.Path {
		return nil, ErrForeignPage
	}
	return u, nil
}

// certificateProfile reads one entry of the list. It says false for the many
// other kinds of configuration. One that cannot be read, or that looks like a
// SCEP profile of a kind nobody knows yet, stays in the list and is unknown.
func certificateProfile(raw json.RawMessage) (CertificateProfile, bool) {
	var entry map[string]any
	if json.Unmarshal(raw, &entry) != nil || entry == nil {
		return CertificateProfile{}, true
	}
	text := func(name string) string { s, _ := entry[name].(string); return s }
	p := CertificateProfile{ID: text("id"), Name: text("displayName"), Type: text("@odata.type"), Format: text("subjectNameFormat"), Store: text("certificateStore")}
	known, ok := kinds[p.Type]
	_, servers := entry["scepServerUrls"]
	if !ok && !servers && p.Type != "" && p.Type != "#microsoft.graph.deviceConfiguration" && !strings.Contains(strings.ToLower(p.Type), "scep") {
		return p, false
	}
	p.Platform, p.FormatName = known.platform, known.formats[p.Format]
	if p.Format == formatCustom {
		p.Custom = text("subjectNameFormatString")
	}
	list, _ := entry["scepServerUrls"].([]any)
	for _, v := range list {
		if s, ok := v.(string); ok {
			p.URLs = append(p.URLs, s)
		}
	}
	return p, true
}
