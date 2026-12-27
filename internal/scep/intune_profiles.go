package scep

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
)

// How a reading of the Intune profiles ended.
const (
	profilesRead              = "read"
	profilesPermissionMissing = "permission_missing"
	profilesFailed            = "failed"
)

// IntuneProfiles is what the certificate profiles of the connected tenant can
// put into the name of a certificate. It is information for an administrator
// and is not kept: nothing that decides about a certificate reads it.
type IntuneProfiles struct {
	State   string          `json:"state"`
	Message string          `json:"message,omitempty"`
	ReadAt  time.Time       `json:"readAt"`
	Items   []IntuneProfile `json:"profiles"`
}

// IntuneProfile is one SCEP certificate profile of Intune.
type IntuneProfile struct {
	Name     string `json:"name"`
	Platform string `json:"platform,omitempty"`
	// CertificateType is user or machine, or empty if Graph named neither.
	CertificateType string `json:"certificateType,omitempty"`
	// Format is the custom text of the subject, or the preset in words.
	Format string `json:"format,omitempty"`
	// Here says that the profile sends its devices to this SCEP profile.
	Here   bool         `json:"here"`
	Class  intune.Class `json:"class"`
	Reason string       `json:"reason"`
	Remedy string       `json:"remedy,omitempty"`
}

// ReadIntuneProfiles reads the SCEP certificate profiles from Microsoft Graph
// and judges their names. It changes nothing in Intune.
func (s *Server) ReadIntuneProfiles(ctx context.Context, actor, id string) (IntuneProfiles, error) {
	p, err := s.connectedToIntune(ctx, id)
	if err != nil {
		return IntuneProfiles{}, err
	}
	var found []intune.CertificateProfile
	err = s.askIntune(ctx, p, func(ctx context.Context, app intune.App) error {
		found, err = s.opts.Intune.CertificateProfiles(ctx, app)
		return err
	})
	var down *intune.Unavailable
	if err != nil && !errors.As(err, &down) {
		return IntuneProfiles{}, err
	}
	out := IntuneProfiles{State: profilesRead, ReadAt: s.now().UTC(), Items: []IntuneProfile{}}
	if err != nil {
		out.State, out.Message = profilesFailed, profilesText(down)
		if down.Step == intune.StepProfiles && down.Status == http.StatusForbidden {
			out.State = profilesPermissionMissing
		}
	}
	for _, f := range found {
		out.Items = append(out.Items, intuneProfile(p, f))
	}
	// What concerns this profile comes first, then what needs a look.
	settled := func(i IntuneProfile) int {
		if i.Class == intune.ClassOpen || i.Class == intune.ClassUnknown {
			return 0
		}
		return 1
	}
	slices.SortStableFunc(out.Items, func(a, b IntuneProfile) int {
		if a.Here != b.Here {
			if a.Here {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(settled(a), settled(b)), strings.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)))
	})
	return out, s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		return s.event(ctx, tx, actor, "scep.intune_profiles_read", id, map[string]any{"result": out.State, "profiles": len(out.Items)})
	})
}

// connectedToIntune is a profile whose app registration can be used.
func (s *Server) connectedToIntune(ctx context.Context, id string) (Profile, error) {
	p, err := s.Profile(ctx, id)
	if err != nil {
		return Profile{}, err
	}
	if p.Authorization != AuthIntune {
		return Profile{}, input("this profile does not use Intune")
	}
	if p.Intune == nil {
		return Profile{}, conflict("this profile is not connected to Intune yet. Run the script on the profile page, or enter the two IDs")
	}
	return p, nil
}

// intuneProfile judges the values as Graph sent them and shows a readable copy.
func intuneProfile(p Profile, f intune.CertificateProfile) IntuneProfile {
	v := intune.Classify(f.Type, f.Format, f.Custom)
	out := IntuneProfile{Name: shown(f.Name, 256), Platform: f.Platform, Format: shown(cmp.Or(f.Custom, f.FormatName), 1024),
		Here: p.URL != "" && slices.ContainsFunc(f.URLs, func(u string) bool {
			return strings.EqualFold(strings.TrimRight(u, "/"), strings.TrimRight(p.URL, "/"))
		}),
		Class: v.Class, Reason: v.Reason, Remedy: v.Remedy}
	if f.Store == "user" || f.Store == "machine" {
		out.CertificateType = f.Store
	}
	return out
}

// shown replaces characters that hide or reorder text, and cuts what is too
// long for a page.
func shown(text string, limit int) string {
	r := []rune(strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) {
			return '\uFFFD'
		}
		return r
	}, text))
	if len(r) > limit {
		return string(r[:limit]) + "…"
	}
	return string(r)
}

func profilesText(down *intune.Unavailable) string {
	const again = " Then read the profiles again."
	switch {
	case down.Step != intune.StepProfiles, errors.Is(down, netguard.ErrRefused):
		return connectionText(down)
	case down.Status == http.StatusForbidden:
		return "Microsoft Graph refused to list the Intune profiles. The app registration needs the application permission " + intune.ProfilesPermission + " with admin consent. If you have just granted it, wait a few minutes."
	case down.Status == http.StatusUnauthorized:
		return "Microsoft Graph did not accept the sign-in for the Intune profiles. Check that the tenant has an Intune license and that the app registration is not disabled." + again
	case down.Status == http.StatusTooManyRequests:
		return "Microsoft Graph limits the number of requests at the moment. Wait a few minutes." + again
	case errors.Is(down, intune.ErrForeignPage):
		return "Microsoft Graph named an address outside its own service for the rest of the list, and VERNIMP did not follow it. Try again later. If it stays, report it as a problem of VERNIMP."
	case errors.Is(down, intune.ErrTooMany), errors.Is(down, intune.ErrTooLarge):
		return "The list of Intune profiles is longer than VERNIMP reads, so nothing of it is shown. Look at the profiles in the Intune admin center."
	case errors.Is(down, context.DeadlineExceeded):
		return "Microsoft Graph did not send the whole list in time. Read the profiles again in a few minutes."
	case down.Status == 0:
		return "Microsoft Graph could not be reached. Check that the server may open HTTPS connections to graph.microsoft.com." + again
	case down.Status >= 500:
		return "Microsoft Graph has a problem at the moment. Wait a few minutes." + again
	}
	return "Microsoft Graph gave no usable answer to the list of Intune profiles. Try again later, or look at the profiles in the Intune admin center."
}

// IntuneReadScript writes the script that lets the connected app registration
// read the profiles of Intune. It makes nothing in Intune.
func (s *Server) IntuneReadScript(ctx context.Context, id string) (IntuneScript, error) {
	p, err := s.connectedToIntune(ctx, id)
	if err != nil {
		return IntuneScript{}, err
	}
	if p.IntuneCertificate == nil || !s.now().Before(p.IntuneCertificate.ExpiresAt) {
		return IntuneScript{}, errIntuneExpired
	}
	out, err := intuneScript(p, intuneDevices{}, "It only adds the permission.")
	if err != nil {
		return IntuneScript{}, err
	}
	const values = "    $v = @{\n"
	before, after, ok := strings.Cut(out.Script, values)
	if !ok {
		return IntuneScript{}, errors.New("the Intune script has no place for the read permission")
	}
	return IntuneScript{Script: before + values + "        ReadProfiles = $true\n" + after}, nil
}
