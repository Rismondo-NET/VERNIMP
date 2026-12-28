package scep

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/issuingca"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// How a reading of the Intune profiles ended.
const (
	profilesRead    = "read"
	profilesRefused = "refused" // Graph answered 403
	profilesFailed  = "failed"
)

// IntuneProfiles is what the certificate profiles of the connected tenant can
// put into the name of a certificate. It is information for an administrator
// and is not kept: nothing that decides about a certificate reads it.
type IntuneProfiles struct {
	Connection *IntuneConnection `json:"connection"`

	State   string          `json:"state"`
	Message string          `json:"message,omitempty"`
	ReadAt  time.Time       `json:"readAt"`
	Items   []IntuneProfile `json:"profiles"`
	// Compared holds the allowed names that Names of each item was compared with.
	// With other names in the profile the proposal is out of date.
	Compared *Names `json:"comparedNames,omitempty"`
}

// IntuneConnection is what a list or a script belongs to. With another value the
// page no longer shows or offers it.
type IntuneConnection struct {
	ProfileID   string `json:"profileId"`
	TenantID    string `json:"tenantId"`
	ClientID    string `json:"clientId"`
	Certificate string `json:"certificateSha256"`
}

func (p Profile) intuneConnection() *IntuneConnection {
	c := IntuneConnection{ProfileID: p.ID}
	if p.Intune != nil {
		c.TenantID, c.ClientID = p.Intune.TenantID, p.Intune.ClientID
	}
	if p.IntuneCertificate != nil {
		c.Certificate = p.IntuneCertificate.Fingerprint
	}
	return &c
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
	// Names is missing for a profile that sends its devices to another server.
	// With it and without Here, Graph sent no address.
	Names *ProposedNames `json:"names,omitempty"`
}

// ReadIntuneProfiles reads the SCEP certificate profiles from Microsoft Graph
// and judges their names. It changes nothing in Intune and no credential here.
// The audit log has the attempt before anybody outside is asked, and the end
// also when the person is gone.
func (s *Server) ReadIntuneProfiles(ctx context.Context, actor, id string) (IntuneProfiles, error) {
	p, err := s.connectedToIntune(ctx, id)
	if err != nil {
		return IntuneProfiles{}, err
	}
	record := func(ctx context.Context, action string, detail map[string]any) error {
		return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error { return s.event(ctx, tx, actor, action, id, detail) })
	}
	if err := record(ctx, "scep.intune_profiles_read_started", nil); err != nil {
		return IntuneProfiles{}, err
	}
	out, err := s.readIntuneProfiles(ctx, p)
	detail := map[string]any{"result": profilesFailed}
	if err == nil {
		detail = map[string]any{"result": out.State, "profiles": len(out.Items)}
	}
	finish, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := errors.Join(err, record(finish, "scep.intune_profiles_read", detail)); err != nil {
		return IntuneProfiles{}, err
	}
	return out, nil
}

func (s *Server) readIntuneProfiles(ctx context.Context, p Profile) (IntuneProfiles, error) {
	var found []intune.CertificateProfile
	ask, cancel := clock.WithTimeout(ctx, intuneTimeout)
	defer cancel()
	_, err := s.withIntuneCredential(ask, p, func(ctx context.Context, app intune.App) (err error) {
		found, err = s.opts.Intune.CertificateProfiles(ctx, app)
		return err
	})
	// A connection that is gone has changed too. That comes before any fault,
	// which can be its consequence.
	now, e := s.connectedToIntune(ctx, p.ID)
	gone := errors.Is(e, store.ErrNotFound) || errors.Is(e, ErrInput) || errors.Is(e, ErrConflict)
	if e != nil && !gone {
		return IntuneProfiles{}, e
	}
	if gone || *now.intuneConnection() != *p.intuneConnection() {
		return IntuneProfiles{}, conflict("the connection to Intune changed while VERNIMP read the profiles. Reload the page and read them again")
	}
	var down *intune.Unavailable
	if err != nil && !errors.As(err, &down) {
		return IntuneProfiles{}, err
	}
	out := IntuneProfiles{Connection: p.intuneConnection(), State: profilesRead, ReadAt: s.now().UTC(), Items: []IntuneProfile{}}
	if err != nil {
		out.State, out.Message = profilesFailed, profilesText(down)
		if down.Step == intune.StepProfiles && down.Status == http.StatusForbidden {
			out.State = profilesRefused
		}
	}
	var compared []intune.CertificateProfile
	var at []int
	for i, f := range found {
		out.Items = append(out.Items, intuneProfile(now, f))
		if out.Items[i].Here || len(f.URLs) == 0 {
			compared, at = append(compared, f), append(at, i)
		}
	}
	// The names of a device identity profile are fixed.
	if out.State == profilesRead && !now.deviceIdentity() {
		out.Compared = &now.Names
		saves, err := s.checkOfNames(ctx, now)
		if err != nil {
			return IntuneProfiles{}, err
		}
		names, err := now.proposeNames(compared, saves)
		if err != nil {
			return IntuneProfiles{}, err
		}
		for i, n := range names {
			out.Items[at[i]].Names = n
		}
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
	return out, nil
}

// checkOfNames says whether UpdateProfile would save p with other names, and
// whether a VERNIMP CA would sign the DNS names that they add. It writes nothing.
func (s *Server) checkOfNames(ctx context.Context, p Profile) (func(Names) error, error) {
	signs := func(string) error { return nil }
	if p.Issuer == issuerVernimp {
		ca, err := s.ca.Outlook(ctx, s.db(), p.CAID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		policy, e := s.ca.LeafPolicy(ctx, s.db(), p.CAID)
		if e != nil && !errors.Is(e, store.ErrNotFound) {
			return nil, e
		}
		if err == nil && e == nil { // otherwise the check for saving names the problem
			signs = func(dns string) error {
				name := dns
				if domain, any := strings.CutPrefix(dns, "*."); any {
					name = "x1." + domain
				}
				order, err := issuingca.ProfileOrder(p.KeyTypes, p.leaf(identity{SANs: []pki.SAN{{Type: pki.SANDNS, Value: name}}}))
				if err != nil {
					return err
				}
				_, err = ca.Sign(ctx, s.db(), policy, "", order)
				if no := (*issuingca.Refusal)(nil); errors.As(err, &no) {
					return input(strings.TrimSuffix(no.Say, "."))
				}
				return err
			}
		}
	}
	return func(n Names) error {
		if s.closedNames(p.Settings) {
			return finalError{closedProfile()}
		}
		in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
		in.Names = n
		ca, err := s.check(ctx, s.db(), &in)
		if err != nil {
			return err
		}
		if err := p.stays(ca.Environment); err != nil {
			return finalError{err}
		}
		for _, dns := range n.DNS {
			if !slices.Contains(p.Names.DNS, dns) {
				if err := signs(dns); err != nil {
					return err
				}
			}
		}
		return nil
	}, nil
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
	v := intune.Classify(f.Type, f.Store, f.Format, f.Custom)
	if p.proven != nil && f.CommonNameAlone(p.proven.mark+markSeparator+intuneDevice) {
		v = intune.Verdict{Class: intune.ClassDeviceID, Reason: "The common name is the mark of this profile and the ID that the device itself has in Entra ID. The certificate gets the ID alone."}
	}
	out := IntuneProfile{Name: shown(f.Name, 256), Platform: f.Platform, Format: shown(cmp.Or(f.Custom, f.FormatName), 1024),
		Here:  slices.ContainsFunc(f.URLs, p.answersAt),
		Class: v.Class, Reason: v.Reason, Remedy: v.Remedy}
	if f.Store == "user" || f.Store == "machine" {
		out.CertificateType = f.Store
	}
	return out
}

// answersAt says whether a request to this address reaches the profile.
func (p Profile) answersAt(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	if id, ok := SplitPath(u); !ok || id != p.ID {
		return false
	}
	origin := func(u *url.URL) string {
		return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), cmp.Or(u.Port(), map[string]string{"https": "443", "http": "80"}[u.Scheme]))
	}
	return slices.ContainsFunc([]string{p.URL, p.HTTPURL}, func(own string) bool {
		o, err := url.Parse(own)
		return own != "" && err == nil && origin(o) == origin(u)
	})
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
		return "Microsoft Graph refused access. The app registration may lack the application permission " + intune.ProfilesPermission + " with admin consent, or Entra ID does not apply it yet. The cause can also be a missing Intune license or a policy of the tenant."
	case down.Status == http.StatusUnauthorized:
		return "Microsoft Graph did not accept the sign-in for the Intune profiles. Check that the tenant has an Intune license and that the app registration is not disabled." + again
	case down.Status == http.StatusTooManyRequests:
		return "Microsoft Graph limits the number of requests at the moment. Wait a few minutes." + again
	case errors.Is(down, intune.ErrForeignPage):
		return "Microsoft Graph named another address than that of the list for its next page, and VERNIMP did not follow it. Try again later. If it stays, report it as a problem of VERNIMP."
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
// read the profiles of Intune. It has no value that the script could set up
// something else with.
func (s *Server) IntuneReadScript(ctx context.Context, id string) (IntuneScript, error) {
	p, err := s.connectedToIntune(ctx, id)
	if err != nil {
		return IntuneScript{}, err
	}
	if p.IntuneCertificate == nil || !s.now().Before(p.IntuneCertificate.ExpiresAt) {
		return IntuneScript{}, errIntuneExpired
	}
	before, after, ok := strings.Cut(intuneSetup, intuneValues)
	if !ok {
		return IntuneScript{}, errors.New("the Intune script has no place for the values")
	}
	values := "    $v = @{ ReadProfiles = $true; TenantId = " + quoted(p.Intune.TenantID) + "; ClientId = " + quoted(p.Intune.ClientID) + " }\n"
	return IntuneScript{Connection: p.intuneConnection(), Script: before + values + after}, nil
}
