package intune

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// ProfilesPermission is the application permission that reading the
// certificate profiles needs. Validation works without it.
const ProfilesPermission = "DeviceManagementConfiguration.Read.All"

// StepProfiles is the step in which Graph lists the profiles of Intune.
const StepProfiles = "profiles"

const (
	// Only the beta version documents the types of SCEP certificate profiles.
	profilesPath = "/beta/deviceManagement/deviceConfigurations"

	// The list holds every configuration profile of the tenant with all its
	// settings, so a page can be long.
	maxProfilePage  = 8 << 20
	maxProfilePages = 200
)

// Why a list was given up. A list with a gap is never returned.
var (
	ErrForeignPage = errors.New("intune: the next page is not one of the same list")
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
	// Version and Modified change with every edit. Either is empty if Graph did
	// not send it.
	Version, Modified string
	// NoNames says that the profile adds no alternative name.
	NoNames bool
	// Alternatives are the alternative names that the profile adds.
	Alternatives []AlternativeName
}

// The kinds of alternative names in Graph.
const (
	SANEmail = "emailAddress"
	SANUPN   = "userPrincipalName"
	SANDNS   = "domainNameService"
	SANURI   = "universalResourceIdentifier"
)

// AlternativeName is a text with variables. Kind is empty for one that cannot be
// read.
type AlternativeName struct{ Kind, Text string }

// alternativeNames reads the list that the Intune admin center writes. Without
// entries in it an older profile can name a kind alone, whose value is the one
// of the user.
func alternativeNames(kind string, custom any) (out []AlternativeName) {
	list, ok := custom.([]any)
	if !ok && custom != nil || kind == "" && len(list) == 0 {
		return []AlternativeName{{}}
	}
	for _, v := range list {
		entry, _ := v.(map[string]any)
		a := AlternativeName{}
		a.Kind, _ = entry["sanType"].(string)
		a.Text, _ = entry["name"].(string)
		if !slices.Contains([]string{SANEmail, SANUPN, SANDNS, SANURI}, a.Kind) || strings.TrimSpace(a.Text) == "" || strayBraces(a.Text) || strings.ContainsFunc(a.Text, hidden) {
			a = AlternativeName{}
		}
		a.Text = strings.Trim(a.Text, " ")
		out = append(out, a)
	}
	if len(list) != 0 {
		return out
	}
	for k := range strings.SplitSeq(kind, ",") {
		switch k = strings.TrimSpace(k); k {
		case "none":
		case SANEmail:
			out = append(out, AlternativeName{k, "{{EmailAddress}}"})
		case SANUPN:
			out = append(out, AlternativeName{k, "{{UserPrincipalName}}"})
		default:
			out = append(out, AlternativeName{})
		}
	}
	return out
}

// CommonNameAlone says whether every device certificate of this Windows profile
// asks for exactly this common name and for no other name.
func (p CertificateProfile) CommonNameAlone(name string) bool {
	return p.Type == typeWindows && p.Format == formatCustom && p.Store == storeMachine && p.NoNames && p.Custom == "CN="+name
}

// Reading is what the certificate profiles of a tenant showed.
type Reading struct {
	Profiles []CertificateProfile
	// Assignments has an entry for each profile whose assignments were asked
	// for and read. It names the groups and filters, and is empty for a profile
	// that is assigned to nobody.
	Assignments map[string]string
}

// ReadProfiles reads the certificate profiles and the assignments of those that
// chosen names. With an error it also returns what it found before, which
// proves what is wrong but never that all is well.
func (c *Client) ReadProfiles(ctx context.Context, app App, chosen func(CertificateProfile) bool) (Reading, error) {
	out := Reading{Assignments: map[string]string{}}
	held, err := c.signIn(ctx, app, graphScope)
	if err != nil {
		return out, err
	}
	defer held.value.Zero()
	failed := c.list(ctx, held.value, profilesPath, func(raw json.RawMessage) bool {
		if p, ok := certificateProfile(raw); ok {
			out.Profiles = append(out.Profiles, p)
		}
		return true
	})
	for _, p := range out.Profiles {
		if !chosen(p) || !plainID(p.ID) {
			continue
		}
		var targets []string
		err := c.list(ctx, held.value, profilesPath+"/"+p.ID+"/assignments", func(raw json.RawMessage) bool {
			var entry struct {
				Target map[string]any `json:"target"`
			}
			if json.Unmarshal(raw, &entry) != nil || len(entry.Target) == 0 {
				return false
			}
			text, err := json.Marshal(entry.Target) // with sorted keys
			targets = append(targets, string(text))
			return err == nil
		})
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		slices.Sort(targets)
		out.Assignments[p.ID] = strings.Join(targets, "\n")
	}
	return out, failed
}

// Assignment is one target of an Intune profile, to show it to an administrator.
type Assignment struct {
	// Kind is group, excluded_group, all_devices, all_users or other.
	Kind    string `json:"kind"`
	GroupID string `json:"groupId,omitempty"`
	// FilterID is a filter that a device has to match, or with FilterMode
	// exclude, one that it must not match.
	FilterID   string `json:"filterId,omitempty"`
	FilterMode string `json:"filterMode,omitempty"`
}

// Targets lists what an entry of Reading.Assignments names, in its order. A
// target that is not known is listed as other.
func Targets(assignments string) []Assignment {
	kinds := map[string]string{
		"#microsoft.graph.groupAssignmentTarget":            "group",
		"#microsoft.graph.exclusionGroupAssignmentTarget":   "excluded_group",
		"#microsoft.graph.allDevicesAssignmentTarget":       "all_devices",
		"#microsoft.graph.allLicensedUsersAssignmentTarget": "all_users",
	}
	out := []Assignment{}
	for line := range strings.Lines(assignments) {
		var target struct {
			Type       string `json:"@odata.type"`
			Group      string `json:"groupId"`
			Filter     string `json:"deviceAndAppManagementAssignmentFilterId"`
			FilterMode string `json:"deviceAndAppManagementAssignmentFilterType"`
		}
		a := Assignment{Kind: "other"}
		if json.Unmarshal([]byte(line), &target) == nil {
			if kind := kinds[target.Type]; kind != "" {
				a.Kind = kind
			}
			if a.GroupID = target.Group; target.Filter != "" && target.FilterMode != "none" {
				a.FilterID, a.FilterMode = target.Filter, target.FilterMode
			}
		}
		out = append(out, a)
	}
	return out
}

// Assigned says whether an entry of Reading.Assignments names anybody. Excluded
// groups alone do not.
func Assigned(assignments string) bool {
	return slices.ContainsFunc(Targets(assignments), func(a Assignment) bool { return a.Kind != "excluded_group" })
}

// plainID keeps an ID that Graph sent from changing the address it is put into.
func plainID(id string) bool {
	return id != "" && !strings.ContainsFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_')
	})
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
	if err := c.list(ctx, held.value, profilesPath, func(raw json.RawMessage) bool {
		if p, ok := certificateProfile(raw); ok {
			out = append(out, p)
		}
		return true
	}); err != nil {
		return nil, err
	}
	return out, nil
}

// list reads every page of a list in Graph. take says false for an entry that
// it cannot read, which ends the list with an error.
func (c *Client) list(ctx context.Context, bearer vault.Secret, path string, take func(json.RawMessage) bool) error {
	next, seen := &url.URL{Scheme: "https", Host: graphHost, Path: path}, map[string]bool{}
	for next != nil {
		if seen[next.String()] || len(seen) == maxProfilePages {
			return &Unavailable{Step: StepProfiles, Status: http.StatusOK, err: ErrTooMany}
		}
		seen[next.String()] = true
		status, data, err := c.fetch(ctx, http.MethodGet, next, bearer, "", nil, maxProfilePage)
		if err != nil || status != http.StatusOK {
			return &Unavailable{Step: StepProfiles, Setup: status == http.StatusUnauthorized || status == http.StatusForbidden, Status: status, err: err}
		}
		var page struct {
			Value *[]json.RawMessage `json:"value"`
			Next  string             `json:"@odata.nextLink"`
		}
		if json.Unmarshal(data, &page) != nil || page.Value == nil {
			return &Unavailable{Step: StepProfiles, Status: status}
		}
		for _, raw := range *page.Value {
			if !take(raw) {
				return &Unavailable{Step: StepProfiles, Status: status}
			}
		}
		if next, err = nextPage(page.Next, path); err != nil {
			return &Unavailable{Step: StepProfiles, Status: status, err: err}
		}
	}
	return nil
}

// nextPage keeps the token inside Graph and the reading inside the one list,
// whatever the answer says. The query belongs to Graph.
func nextPage(raw, path string) (*url.URL, error) {
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, graphHost) || u.User != nil || u.Fragment != "" || u.Path != path {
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
	switch v := entry["version"].(type) {
	case float64:
		p.Version = strconv.FormatFloat(v, 'f', -1, 64)
	case string:
		p.Version = v
	}
	p.Modified = text("lastModifiedDateTime")
	names, _ := entry["customSubjectAlternativeNames"].([]any)
	p.NoNames = text("subjectAlternativeNameType") == "none" && len(names) == 0 && (names != nil || entry["customSubjectAlternativeNames"] == nil)
	p.Alternatives = alternativeNames(text("subjectAlternativeNameType"), entry["customSubjectAlternativeNames"])
	list, _ := entry["scepServerUrls"].([]any)
	for _, v := range list {
		if s, ok := v.(string); ok {
			p.URLs = append(p.URLs, s)
		}
	}
	return p, true
}
