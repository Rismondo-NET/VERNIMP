package scep

import (
	"errors"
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
	Missing []MissingName `json:"missing"`
	// Open is what the text in Intune does not show.
	Open []OpenName `json:"open"`
}

// NameEntry is one entry of a list. One for the subject has the form O=Example.
type NameEntry struct {
	List  string `json:"list"`
	Value string `json:"value"`
}

// MissingName is an entry that the profile does not cover.
type MissingName struct {
	NameEntry
	// Wider holds the texts in Intune with a fixed part that is not in the entry,
	// because no entry of this list can have it.
	Wider []string `json:"wider,omitempty"`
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

const (
	directoryName   = "OnPrem_Distinguished_Name"
	accountVariable = "OnPremisesSecurityIdentifier"
)

func oneOf(list []string, name string) bool {
	return slices.ContainsFunc(list, func(known string) bool { return strings.EqualFold(known, name) })
}

func braces(name string) string { return "{{" + name + "}}" }

// derived is an entry, or the reason why there is none. With inIntune no entry
// would help.
type derived struct {
	value, reason string
	inIntune      bool
	// wider is the text in Intune if the entry leaves out a fixed part of it,
	// because the list cannot hold that.
	wider string
}

func open(reason string) derived    { return derived{reason: reason} }
func correct(reason string) derived { return derived{reason: reason, inIntune: true} }

// proposeNames compares the names of the Intune profiles with those that p allows.
// The CA can have limits of its own, so saves is the check for saving, and what
// it refuses is not proposed. It reads the database, so it runs at most twice and
// once more for each different entry, however many Intune profiles there are.
func (p Profile) proposeNames(found []intune.CertificateProfile, saves func(Names) error) ([]*ProposedNames, error) {
	out := make([]*ProposedNames, len(found))
	var all []NameEntry
	seen := map[NameEntry]bool{}
	for i, f := range found {
		n := p.compareNames(f)
		out[i] = &n
		for _, e := range n.Missing {
			if !seen[e.NameEntry] {
				seen[e.NameEntry], all = true, append(all, e.NameEntry)
			}
		}
	}
	refused := func(err error) bool { return errors.Is(err, ErrInput) || errors.Is(err, ErrConflict) }
	if err := saves(p.Names); refused(err) {
		for _, n := range out {
			if len(n.Missing)+len(n.Open) != 0 {
				*n = ProposedNames{Missing: []MissingName{}, Open: []OpenName{{Reason: "VERNIMP proposes no entries, because this SCEP profile cannot be saved as it is: " + err.Error() + ". Choose Edit on this page and correct this first."}}}
			}
		}
		return out, nil
	} else if err != nil {
		return nil, err
	}
	if len(all) == 0 {
		return out, nil
	}
	if err := saves(p.Names.with(all...)); err == nil {
		return out, nil
	} else if !refused(err) {
		return nil, err
	}
	reasons := map[NameEntry]error{}
	for _, e := range all {
		if err := saves(p.Names.with(e)); refused(err) {
			reasons[e] = err
		} else if err != nil {
			return nil, err
		}
	}
	for _, n := range out {
		names, kept := p.Names, []MissingName{}
		for _, e := range n.Missing {
			err := reasons[e.NameEntry]
			if err == nil {
				// Only the length of a list depends on the other entries.
				more := names.with(e.NameEntry)
				if err = more.validate(); err == nil {
					names, kept = more, append(kept, e)
					continue
				}
			}
			n.Open = append(n.Open, OpenName{Reason: "This profile cannot have the entry " + shown(e.Value, 100) + ": " + err.Error() + "."})
		}
		n.Missing = kept
	}
	return out, nil
}

func (p Profile) compareNames(f intune.CertificateProfile) ProposedNames {
	out := ProposedNames{Missing: []MissingName{}, Open: []OpenName{}}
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
		case p.Names.covers(e):
		default:
			i := slices.IndexFunc(out.Missing, func(m MissingName) bool { return m.NameEntry == e })
			if i < 0 {
				i, out.Missing = len(out.Missing), append(out.Missing, MissingName{NameEntry: e})
			}
			if m := &out.Missing[i]; d.wider != "" && !slices.Contains(m.Wider, d.wider) {
				m.Wider = append(m.Wider, d.wider)
			}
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
	case p.manages(managedCommonName):
		// Next to Intune a list applies to every common name, also to one that
		// repeats an alternative name. Without a list an entry would narrow what
		// Intune decides.
		if len(p.Names.CommonNames) != 0 {
			add(listCommonNames, "", d)
		}
		return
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
		case d.value != "": // an address, so its text can be the entry
			d = textEntry(field, f.Value)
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
	first, around := intune.Variables(label)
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
	return derived{value: "*." + domain, wider: lost(text, strings.Join(around, ""))}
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
	local, domain, _ := strings.Cut(text, "@")
	_, around := intune.Variables(local)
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
	return derived{value: domain, wider: lost(text, strings.Join(around, ""))}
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
	case strings.HasPrefix(sidURI, strings.ToLower(head)) &&
		(len(vars) != 1 || !strings.EqualFold(vars[0], accountVariable) || len(head) != len(sidURI) || fixed[0] != head || fixed[1] != ""):
		// Only the documented form, the prefix and this variable, asks for every
		// account.
		return open("An entry for " + shown(text, 100) + " would allow the identifier (SID) of every Windows account.")
	}
	n := Names{URIPrefixes: []string{head}}
	if n.validate() != nil || !uriWithin(head, sample(fixed)) {
		return correct("VERNIMP does not accept " + shown(text, 100) + " as a URI. Correct it in Intune.")
	}
	if len(vars) == 0 {
		return derived{value: head}
	}
	return derived{value: head, wider: lost(text, strings.TrimPrefix(strings.Join(fixed, ""), head))}
}

// lost is the text in Intune if a fixed part of it is not in the entry.
func lost(text, part string) string {
	if part == "" {
		return ""
	}
	return shown(text, 100)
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

// with returns the names and these entries. It leaves the lists of n alone.
func (n Names) with(entries ...NameEntry) Names {
	added, subject := map[string][]string{}, map[string][]string{}
	for _, e := range entries {
		if field, value, _ := strings.Cut(e.Value, "="); e.List == listSubject {
			subject[field] = append(subject[field], value)
			continue
		}
		added[e.List] = append(added[e.List], e.Value)
	}
	for name, list := range map[string]*[]string{listCommonNames: &n.CommonNames, listDNS: &n.DNS, listEmail: &n.EmailDomains, listUPN: &n.UPNSuffixes, listURI: &n.URIPrefixes} {
		if more := added[name]; more != nil {
			*list = slices.Concat(*list, more)
		}
	}
	if len(subject) != 0 {
		for field, values := range n.Subject {
			subject[field] = slices.Concat(values, subject[field])
		}
		n.Subject = subject
	}
	return n
}
