package scep

import (
	"context"
	"errors"
	"maps"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/namepolicy"
	"github.com/Rismondo-NET/VERNIMP/internal/scep/intune"
)

// The lists of Names, as the API calls them.
const (
	listCommonNames = "commonNames"
	listDNS         = "dns"
	listEmail       = "emailDomains"
	listUPN         = "upnSuffixes"
	listURI         = "uriPrefixes"
	listSubject     = "subject"
)

// ProposedNames compares what one certificate profile of Intune requests with
// the names that a SCEP profile allows. It is a proposal for the form that edits
// the profile: nothing here stores it or decides about a certificate.
type ProposedNames struct {
	// Missing are entries that the profile would accept and does not have.
	Missing []NameEntry `json:"missing"`
	// Open is what the text in Intune does not show.
	Open []OpenName `json:"open"`
}

// NameEntry is one entry of a list. One for the subject has the form O=Example.
type NameEntry struct {
	List  string `json:"list"`
	Value string `json:"value"`
}

// OpenName is a name without an entry to propose.
type OpenName struct {
	// List is where the administrator can enter it. Without one no entry helps,
	// and Reason says what does.
	List string `json:"list,omitempty"`
	// Listed says that the list has entries, which can cover the name already.
	Listed bool   `json:"listed,omitempty"`
	Reason string `json:"reason"`
}

// What is known about the values of variables. Case does not matter here.
var (
	addressVariables = []string{"UserPrincipalName", "OnPremisesUserPrincipalName", "EmailAddress"}
	// Without a dot the value stays within one label of a DNS name.
	labelVariables = []string{"DeviceName", "AAD_Device_ID", "AzureADDeviceId", "DeviceId", "Device_Serial", "SerialNumber", "Device_IMEI", "IMEINumber", "IMEI", "MEID", "WiFiMacAddress"}
	// The keywords of Intune that VERNIMP has a list for.
	subjectOfIntune = map[string]string{"E": fieldEmail, "EMAIL": fieldEmail, "S": "ST", "ST": "ST", "O": "O", "OU": "OU", "L": "L", "C": "C", fieldDomain: fieldDomain, "SERIALNUMBER": "SERIALNUMBER"}
	// A prefix that is only a scheme allows all of it. That is right for a scheme
	// of an application, such as IntuneDeviceId, and not for these.
	sharedSchemes = []string{"http", "https", "ldap", "ldaps", "ftp", "file", "tag", "urn"}
)

const directoryName = "OnPrem_Distinguished_Name"

func oneOf(list []string, name string) bool {
	return slices.ContainsFunc(list, func(known string) bool { return strings.EqualFold(known, name) })
}

func braces(name string) string { return "{{" + name + "}}" }

// derived is an entry, or the reason why there is none. With inIntune no entry
// would help.
type derived struct {
	value, reason string
	inIntune      bool
}

func open(reason string) derived    { return derived{reason: reason} }
func correct(reason string) derived { return derived{reason: reason, inIntune: true} }

// proposeNames compares the names of an Intune profile with those that p allows.
func (s *Server) proposeNames(ctx context.Context, p Profile, f intune.CertificateProfile) (*ProposedNames, error) {
	if p.deviceIdentity() {
		return nil, nil
	}
	out := p.compareNames(f)
	// The CA can have limits of its own. What saving would refuse is not proposed.
	in := ProfileInput{Name: p.Name, CAID: p.CAID, Settings: p.Settings}
	saves := func(n Names) error {
		next := in
		next.Names = n
		_, err := s.check(ctx, s.db(), &next)
		return err
	}
	if err := saves(p.Names); errors.Is(err, ErrInput) || errors.Is(err, ErrConflict) {
		return &out, nil // the form names this problem, whatever the names are
	} else if err != nil {
		return nil, err
	}
	names, kept := p.Names, []NameEntry{}
	for _, e := range out.Missing {
		more := names.with(e)
		switch err := saves(more); {
		case err == nil:
			names, kept = more, append(kept, e)
		case errors.Is(err, ErrInput):
			out.Open = append(out.Open, OpenName{Reason: "This profile cannot have the entry " + shown(e.Value, 100) + ": " + err.Error() + "."})
		default:
			return nil, err
		}
	}
	out.Missing = kept
	return &out, nil
}

func (p Profile) compareNames(f intune.CertificateProfile) ProposedNames {
	out := ProposedNames{Missing: []NameEntry{}, Open: []OpenName{}}
	unclear := func(o OpenName) {
		if !slices.Contains(out.Open, o) {
			out.Open = append(out.Open, o)
		}
	}
	add := func(list, field string, d derived) {
		e := NameEntry{list, d.value}
		if field != "" {
			e.Value = field + "=" + d.value
		}
		switch {
		case p.Issuer == issuerACME && list != listDNS && list != listSubject:
			unclear(OpenName{Reason: "This profile uses a public CA, which only issues DNS names. Remove every other kind of name in Intune, or use a profile with another CA."})
		case d.inIntune:
			unclear(OpenName{Reason: d.reason})
		case d.reason != "":
			unclear(OpenName{List: list, Listed: p.Names.has(list, field), Reason: d.reason})
		case p.Names.covers(e) || slices.Contains(out.Missing, e):
		default:
			out.Missing = append(out.Missing, e)
		}
	}

	if len(f.Alternatives) > maxNames {
		unclear(OpenName{Reason: "The profile has more alternative names than VERNIMP accepts in a request. Remove some in Intune."})
		return out
	}
	for _, a := range f.Alternatives {
		switch a.Kind {
		case intune.SANDNS:
			add(listDNS, "", dnsEntry(a.Text))
		case intune.SANEmail:
			add(listEmail, "", addressEntry(a.Text))
		case intune.SANUPN:
			add(listUPN, "", addressEntry(a.Text))
		case intune.SANURI:
			add(listURI, "", uriEntry(a.Text))
		default:
			unclear(OpenName{Reason: "VERNIMP cannot read an alternative name of this profile. Look at it in the Intune admin center, and enter what it needs with Edit on this page."})
		}
	}

	fields, reason := f.Subject()
	if reason != "" {
		unclear(OpenName{List: listCommonNames, Listed: p.Names.has(listCommonNames, ""), Reason: reason})
		return out
	}
	names := 0
	for _, field := range fields {
		if field.Key != "CN" {
			p.compareField(field, add)
			continue
		}
		if names++; names > 1 {
			unclear(OpenName{Reason: "The subject has more than one common name, and VERNIMP refuses that. Keep one in Intune."})
			break
		}
		p.compareCommonName(field.Value, f.Alternatives, add)
	}
	if names == 0 && len(f.Alternatives) == 0 {
		unclear(OpenName{Reason: "The profile requests no name. Add a common name or an alternative name in Intune."})
	}
	return out
}

func (p Profile) compareCommonName(text string, alternatives []intune.AlternativeName, add func(list, field string, d derived)) {
	if vars, _ := intune.Variables(text); slices.Contains(vars, directoryName) {
		add(listSubject, "", open(braces(directoryName)+" becomes several fields, for example OU and DC, and does not show their values."))
	}
	d := textEntry("CN", text)
	switch {
	case p.manages(managedCommonName) && len(p.Names.CommonNames) == 0:
		return // an entry would narrow what Intune decides
	case text != "" && slices.ContainsFunc(alternatives, func(a intune.AlternativeName) bool { return strings.EqualFold(a.Text, text) }):
		return // a common name that repeats an alternative name needs no entry
	case d.value != "" && p.Names.covers(NameEntry{listCommonNames, d.value}):
		return
	}
	// Without alternative names VERNIMP makes one of a DNS name, except with AD CS.
	if len(alternatives) == 0 && p.Issuer != issuerADCS {
		if name := dnsEntry(text); name.value != "" || p.Issuer == issuerACME {
			add(listDNS, "", name)
			return
		}
	}
	add(listCommonNames, "", d)
}

func (p Profile) compareField(f intune.SubjectField, add func(list, field string, d derived)) {
	field := subjectOfIntune[f.Key]
	vars, _ := intune.Variables(f.Value)
	switch {
	case field == "":
		add(listSubject, "", correct("VERNIMP does not accept the subject field "+f.Key+". Remove it in Intune."))
	case p.isMark(attribute{field, f.Value}), p.manages(managedSubject) && len(p.Names.Subject[field]) == 0:
	case slices.Contains(vars, directoryName):
		add(listSubject, "", open(braces(directoryName)+" becomes several fields, for example OU and DC, and does not show their values."))
	case field == fieldEmail:
		d := addressEntry(f.Value)
		switch {
		case d.value != "" && len(vars) != 0:
			d.value = "*@" + d.value
		case d.value != "":
			d.value = f.Value
		case !d.inIntune:
			d.reason += " The entry has the form " + fieldEmail + "=*@example.test."
		}
		add(listSubject, field, d)
	default:
		add(listSubject, field, textEntry(field, f.Value))
	}
}

// textEntry replaces each variable with an asterisk, which stands for any text.
func textEntry(field, text string) derived {
	_, fixed := intune.Variables(text)
	whole := strings.Join(fixed, "")
	switch {
	case text == "":
		return correct("The subject has an empty field, and VERNIMP refuses that. Correct it in Intune.")
	case strings.Contains(whole, "*"):
		return open("The text in Intune has an asterisk, and here an asterisk stands for any text.")
	case len(whole) > fieldLimit(field) || field == "CN" && len([]rune(whole)) > 64:
		return correct("A subject field is longer than VERNIMP accepts. Shorten it in Intune.")
	}
	value := strings.Join(fixed, "*")
	for strings.Contains(value, "**") {
		value = strings.ReplaceAll(value, "**", "*")
	}
	return derived{value: value}
}

// sample puts a plain value in the place of each variable, to see whether an
// entry allows the result.
func sample(fixed []string) string { return strings.Join(fixed, "x1") }

// dnsEntry gives the name itself, or *.domain if variables only stand in the
// first label.
func dnsEntry(text string) derived {
	vars, fixed := intune.Variables(text)
	label, domain, found := strings.Cut(text, ".")
	first, _ := intune.Variables(label)
	dotted := slices.IndexFunc(vars, func(v string) bool { return !oneOf(labelVariables, v) })
	domain = strings.ToLower(domain)
	switch {
	case strings.Contains(text, "*"):
		return correct("VERNIMP refuses requests with a wildcard DNS name. Remove the asterisk in Intune.")
	case !found && len(vars) != 0 && dotted >= 0:
		return open(braces(vars[dotted]) + " does not show the domain of the DNS name.")
	case !found && len(vars) != 0:
		return correct("The DNS name " + shown(text, 100) + " has no domain, and VERNIMP refuses such a name. Add the domain in Intune, for example " + braces(vars[0]) + ".ad.example.test.")
	case len(vars) > len(first):
		return open("The domain of the DNS name " + shown(text, 100) + " has a variable, so it does not show.")
	case !namepolicy.ValidDNSName(sample(fixed)):
		return correct("VERNIMP does not accept " + shown(text, 100) + " as a DNS name. Correct it in Intune.")
	case len(vars) == 0:
		return derived{value: strings.ToLower(text)}
	case dotted >= 0:
		return open(braces(vars[dotted]) + " can contain a dot, and an entry such as *." + domain + " only allows names one level below.")
	case !namepolicy.ValidDNSName(domain):
		return open("An entry such as *." + domain + " needs a domain with a dot, so only complete DNS names can be entered.")
	}
	return derived{value: "*." + domain}
}

// addressEntry gives the part after the at sign.
func addressEntry(text string) derived {
	vars, fixed := intune.Variables(text)
	signs, address, unknown := strings.Count(strings.Join(fixed, ""), "@"), "", ""
	for _, v := range vars {
		switch {
		case oneOf(addressVariables, v):
			signs, address = signs+1, v
		case !oneOf(labelVariables, v) && !oneOf([]string{"UserName", "FullyQualifiedDomainName", "OnPremisesSamAccountName"}, v):
			unknown = v
		}
	}
	_, domain, _ := strings.Cut(text, "@")
	inDomain, _ := intune.Variables(domain)
	switch {
	case signs > 1:
		return correct("The name " + shown(text, 100) + " gets more than one at sign, and VERNIMP refuses that. Correct it in Intune.")
	case address != "":
		return open(braces(address) + " does not show the domain after the at sign.")
	case signs == 0 && unknown != "":
		return open("VERNIMP does not know the values of " + braces(unknown) + ".")
	case signs == 0:
		return correct("The name " + shown(text, 100) + " has no at sign, and VERNIMP refuses such a name. Correct it in Intune, for example {{UserName}}@example.test.")
	case len(inDomain) != 0:
		return open("The domain of " + shown(text, 100) + " has a variable, so it does not show.")
	}
	domain = strings.ToLower(domain)
	if !namepolicy.ValidDNSName(domain) || !atDomain([]string{domain}, sample(fixed)) {
		return correct("VERNIMP does not accept " + shown(text, 100) + " as an address. Correct it in Intune.")
	}
	return derived{value: domain}
}

// uriEntry gives the text before the first variable, back to the last whole
// part, because an entry never ends inside one.
func uriEntry(text string) derived {
	vars, fixed := intune.Variables(text)
	head := text
	if len(vars) != 0 {
		head = fixed[0]
		if i := strings.IndexAny(head, "?#"); i >= 0 {
			head = head[:i]
		}
		head = head[:strings.LastIndexAny(head, "/:")+1]
	}
	const unseen = "The text in Intune does not show how far all URIs are the same."
	u, err := url.Parse(head)
	switch {
	case len(vars) != 0 && head == "":
		return open(unseen)
	case err != nil || u.Scheme == "":
		return correct("VERNIMP does not accept " + shown(text, 100) + " as a URI. Correct it in Intune.")
	case u.Opaque == "" && u.Host == "" && u.Path == "" && (oneOf(sharedSchemes, u.Scheme) || !strings.HasSuffix(head, "://")):
		return open(unseen)
	case strings.HasPrefix(sidURI, strings.ToLower(head)) && (len(head) < len(sidURI) || len(vars) == 0 || fixed[0] != head):
		// Only the documented form, with nothing but a variable after it, asks for
		// every account.
		return open("An entry for " + shown(text, 100) + " would allow the identifier (SID) of every Windows account.")
	}
	n := Names{URIPrefixes: []string{head}}
	if n.validate() != nil || !uriWithin(head, sample(fixed)) {
		return correct("VERNIMP does not accept " + shown(text, 100) + " as a URI. Correct it in Intune.")
	}
	return derived{value: head}
}

func (n Names) list(name string) []string {
	return map[string][]string{listCommonNames: n.CommonNames, listDNS: n.DNS, listEmail: n.EmailDomains, listUPN: n.UPNSuffixes, listURI: n.URIPrefixes}[name]
}

// has says whether a list has entries, for the subject those of one field.
func (n Names) has(list, field string) bool {
	if list == listSubject {
		return len(n.Subject[field]) != 0 || field == "" && len(n.Subject) != 0
	}
	return len(n.list(list)) != 0
}

// covers says whether everything that an entry allows is allowed already. An
// asterisk in the entry only fits an asterisk in a rule, so it stands for itself.
func (n Names) covers(e NameEntry) bool {
	switch e.List {
	case listDNS:
		return n.allowsDNS(e.Value)
	case listURI:
		return slices.ContainsFunc(n.URIPrefixes, func(prefix string) bool { return uriWithin(prefix, e.Value) })
	case listCommonNames:
		return matches(n.CommonNames, e.Value)
	case listSubject:
		field, value, _ := strings.Cut(e.Value, "=")
		return matches(n.Subject[field], value)
	}
	return slices.Contains(n.list(e.List), e.Value)
}

func (n Names) with(e NameEntry) Names {
	add := func(list []string) []string { return append(slices.Clone(list), e.Value) }
	switch e.List {
	case listCommonNames:
		n.CommonNames = add(n.CommonNames)
	case listDNS:
		n.DNS = add(n.DNS)
	case listEmail:
		n.EmailDomains = add(n.EmailDomains)
	case listUPN:
		n.UPNSuffixes = add(n.UPNSuffixes)
	case listURI:
		n.URIPrefixes = add(n.URIPrefixes)
	case listSubject:
		field, value, _ := strings.Cut(e.Value, "=")
		if n.Subject = maps.Clone(n.Subject); n.Subject == nil {
			n.Subject = map[string][]string{}
		}
		n.Subject[field] = append(slices.Clone(n.Subject[field]), value)
	}
	return n
}
