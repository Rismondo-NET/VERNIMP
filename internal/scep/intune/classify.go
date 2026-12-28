package intune

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Class says what a certificate profile of Intune can put into the common name
// of a request. It describes a profile as it was when it was read, not the one
// that a challenge came from. So it never allows a certificate: for a device
// identity profile without a list of IDs, one profile that can ask for its
// names, or that cannot be judged, stops the issuing, see KeepsOut.
type Class string

const (
	// ClassDeviceID is a common name that is always the ID the device itself has
	// in Entra ID.
	ClassDeviceID Class = "device_id"
	// ClassNotDeviceID is a common name that is never such an ID.
	ClassNotDeviceID Class = "not_device_id"
	// ClassOpen is a common name that could be the ID of another device.
	ClassOpen Class = "open"
	// ClassUnknown is a profile that this version cannot judge.
	ClassUnknown Class = "unknown"
)

// Verdict is a class with its reason and, unless it is settled, what would
// settle it. Both are sentences for the administrator.
type Verdict struct {
	Class  Class
	Reason string
	Remedy string
	// name is an open common name in which only IDs and the names of users
	// stand beside fixed text, so that the fixed text is certain to stay.
	name string
}

// KeepsOut says that the common name can never be this mark, a hyphen and a
// device ID, whatever the values of its variables are. Where a device or an
// unknown variable can fill the name, or it cannot be judged, the answer is no.
func (v Verdict) KeepsOut(mark string) bool {
	if v.Class == ClassDeviceID || v.Class == ClassNotDeviceID {
		return true
	}
	if v.name == "" {
		return false
	}
	fixed, inName, form := variable.Split(v.name, -1), variablesOf(v.name), strings.ToUpper(mark)+"-"
	other := func(extra string) func(rune) bool {
		return func(r rune) bool { return !strings.ContainsRune("0123456789-abcdefABCDEF"+extra, r) }
	}
	if strings.ContainsFunc(strings.Join(fixed, ""), other(" ghijklmnopqrstuvwxyzGHIJKLMNOPQRSTUVWXYZ")) {
		return true // neither the mark nor an ID has this character, and nobody cuts it off
	}
	start, end := strings.ToUpper(fixed[0]), fixed[len(fixed)-1]
	if len(inName) == 0 {
		return !strings.HasPrefix(start, form)
	}
	if !slices.ContainsFunc(inName, func(v string) bool { return slices.Contains(plainUser, v) }) {
		start += "????????-" // how an ID begins. One that is missing would leave the name of a user alone.
	}
	for i := range min(len(start), len(form)) {
		if start[i] != '?' && start[i] != form[i] {
			return true
		}
	}
	// The form ends with an ID, which has 36 characters.
	return strings.ContainsFunc(end[max(0, len(end)-36):], other(""))
}

// kind is a documented type of a SCEP certificate profile.
type kind struct {
	platform    string
	formats     map[string]string // the names of its own subjectNameFormat enum
	workProfile bool              // on a device that belongs to the user
}

// The two enums share names but not their numbers, and only the first one has
// presets with an ID. Graph sends names, so a number is unknown.
var (
	appleFormats = map[string]string{"commonName": "Common name", "commonNameAsEmail": "Common name as email", "commonNameIncludingEmail": "Common name including email",
		"commonNameAsIMEI": "Common name as IMEI", "commonNameAsSerialNumber": "Common name as serial number", formatCustom: "Custom"}
	otherFormats = map[string]string{"commonName": "Common name", "commonNameAsEmail": "Common name as email", "commonNameIncludingEmail": "Common name including email",
		"commonNameAsIMEI": "Common name as IMEI", "commonNameAsSerialNumber": "Common name as serial number", formatCustom: "Custom",
		"commonNameAsAadDeviceId": "Common name as Entra device ID", "commonNameAsIntuneDeviceId": "Common name as Intune device ID", "commonNameAsDurableDeviceId": "Common name as durable device ID"}
	kinds = map[string]kind{
		typeWindows: {platform: platformWindows, formats: otherFormats},
		"#microsoft.graph.windowsPhone81SCEPCertificateProfile":     {platform: "Windows Phone 8.1", formats: otherFormats},
		"#microsoft.graph.androidScepCertificateProfile":            {platform: "Android device administrator", formats: otherFormats},
		"#microsoft.graph.androidForWorkScepCertificateProfile":     {platform: "Android for Work", formats: otherFormats, workProfile: true},
		"#microsoft.graph.androidWorkProfileScepCertificateProfile": {platform: "Android, personally owned with work profile", formats: otherFormats, workProfile: true},
		"#microsoft.graph.androidDeviceOwnerScepCertificateProfile": {platform: "Android, corporate-owned", formats: otherFormats},
		"#microsoft.graph.aospDeviceOwnerScepCertificateProfile":    {platform: platformAOSP, formats: otherFormats},
		"#microsoft.graph.iosScepCertificateProfile":                {platform: "iOS and iPadOS", formats: appleFormats},
		"#microsoft.graph.macOSScepCertificateProfile":              {platform: "macOS", formats: appleFormats},
	}
)

const (
	typeWindows = "#microsoft.graph.windows81SCEPCertificateProfile"

	platformWindows = "Windows"
	platformAOSP    = "Android (AOSP)"

	formatCustom = "custom"

	varEntraID    = "AAD_Device_ID"
	varEntraIDToo = "AzureADDeviceId"
	varIntuneID   = "DeviceId"
	// varDirectoryName is replaced by a whole name with several fields, which can
	// bring a common name of its own.
	varDirectoryName = "OnPrem_Distinguished_Name"
	varDomainName    = "FullyQualifiedDomainName"

	storeUser    = "user"
	storeMachine = "machine"

	remedyDeviceID = "For device certificates, make the common name {{AAD_Device_ID}} and nothing else. For user certificates, add fixed text with an @ to the common name, for example CN={{UserName}}@users.example.test."
	remedyUnclear  = "Write the subject name format as plain fields with one common name, for example CN={{AAD_Device_ID}}, without quotation marks, backslashes or plus signs."
	remedyUnknown  = "Look at this profile in the Intune admin center."
	remedyStore    = "Use {{AAD_Device_ID}} in device certificates, and the names of users only in user certificates."
)

// What Microsoft documents about the variables that a subject can hold. A person
// with access to the device can forge its properties. Names of users come from
// the directory.
var (
	fromDevice = []string{"DeviceName", varDomainName, "Device_Serial", "SerialNumber", "SERIALNUMBER", "Device_IMEI", "IMEINumber", "IMEI", "MEID", "WiFiMacAddress"}
	fromUser   = []string{"UserName", "UserPrincipalName", "EmailAddress", "OnPremisesSamAccountName", "GivenName", "SurName"}
	// Entra ID allows no comma, plus sign or backslash in a user principal name,
	// so the text after these stays where it is.
	plainUser = []string{"UserName", "UserPrincipalName"}

	// Without support by the platform or the type of certificate a device gets
	// no certificate, or one that nobody documents.
	notOnAOSP        = []string{"OnPremisesSamAccountName", varDirectoryName, "Department"}
	notOnWorkProfile = []string{"Device_Serial", "SerialNumber", "Device_IMEI", "IMEINumber", "IMEI", "MEID"}

	// fields are the keywords of a subject. Another one could be read
	// differently by Intune.
	fields = []string{"CN", "E", "OU", "O", "L", "S", "ST", "C", "G", "SN", "T", "I", "DC", "STREET", "SERIALNUMBER", "TITLE", "GIVENNAME", "INITIALS", "EMAIL"}

	variable = regexp.MustCompile(`\{\{([A-Za-z0-9_]+)\}\}`)
)

// unsupported says why Intune does not offer a variable to a kind of profile, or
// nothing. It ignores the case of the name, because that rules out more.
func unsupported(k kind, store, name string) string {
	in := func(list []string) bool {
		return slices.ContainsFunc(list, func(known string) bool { return strings.EqualFold(known, name) })
	}
	user := in(fromUser) || strings.EqualFold(name, varDirectoryName)
	switch {
	case user && store == storeMachine:
		return "Intune puts no names of users into device certificates, so it is not certain what becomes of {{" + name + "}}."
	case user && store != storeUser:
		return "Microsoft Graph did not say whether this profile is for users or for devices, and only certificates for users can have {{" + name + "}}."
	case k.platform == platformAOSP && in(notOnAOSP):
		return "Intune does not support {{" + name + "}} on Android (AOSP)."
	case k.platform != platformWindows && strings.EqualFold(name, varDomainName):
		return "Intune supports {{" + name + "}} only on Windows."
	case k.workProfile && in(notOnWorkProfile):
		return "Android 12 and later does not give {{" + name + "}} to a work profile on a personal device."
	}
	return ""
}

// Classify judges the type, the certificate store, the name of the format and
// the custom text of a profile, each exactly as Graph sent it. It has no other
// input and no effect. In doubt the answer is open or unknown.
func Classify(odataType, store, format, custom string) Verdict {
	k, ok := kinds[odataType]
	if !ok {
		return Verdict{Class: ClassUnknown, Reason: "VERNIMP does not know this kind of profile.", Remedy: remedyUnknown}
	}
	if _, ok := k.formats[format]; !ok {
		return Verdict{Class: ClassUnknown, Reason: "VERNIMP does not know the subject name format of this profile.", Remedy: remedyUnknown}
	}
	if format == formatCustom {
		for _, name := range variablesOf(custom) {
			if reason := unsupported(k, store, name); reason != "" {
				return Verdict{Class: ClassUnknown, Reason: reason, Remedy: remedyStore}
			}
		}
		return classifyCustom(custom)
	}
	switch format {
	case "commonNameAsAadDeviceId":
		return open("Microsoft's documentation of this preset does not say clearly which ID it uses.")
	case "commonNameAsIntuneDeviceId", "commonNameAsDurableDeviceId":
		return open("The common name is another ID than the one of Entra ID, but it can look the same.")
	case "commonNameAsIMEI", "commonNameAsSerialNumber":
		return open("The device itself reports this value. Somebody who holds the device can forge it, so it could be the ID of another device.")
	}
	return open("The name comes from the user or the directory. Microsoft does not document that it can never look like a device ID.")
}

func open(reason string) Verdict {
	return Verdict{Class: ClassOpen, Reason: reason, Remedy: remedyDeviceID}
}

func unclear(reason string) Verdict {
	return Verdict{Class: ClassUnknown, Reason: reason, Remedy: remedyUnclear}
}

func classifyCustom(custom string) Verdict {
	found, reason := subjectFields(custom)
	if reason != "" {
		return unclear(reason)
	}
	name, count, others := "", 0, []string(nil)
	for _, f := range found {
		if f.Key == "CN" {
			count, name = count+1, f.Value
			continue
		}
		others = append(others, variablesOf(f.Value)...)
	}
	inName := variablesOf(name)
	switch {
	case count > 1:
		return unclear("The subject name format has more than one common name.")
	case slices.Contains(inName, varDirectoryName) || slices.Contains(others, varDirectoryName):
		return unclear("{{" + varDirectoryName + "}} becomes several fields and can bring a common name of its own.")
	case count == 0:
		return open("The subject name format has no common name.")
	}
	for _, v := range others {
		if v != varEntraID && v != varEntraIDToo && v != varIntuneID {
			return Verdict{Class: ClassOpen, Reason: "Another field holds {{" + v + "}}. Microsoft does not document that its value can never affect the common name.",
				Remedy: "Remove that variable or put fixed text in its place."}
		}
	}
	if name == "{{"+varEntraID+"}}" || name == "{{"+varEntraIDToo+"}}" {
		return Verdict{Class: ClassDeviceID, Reason: "The common name is always the ID that the device itself has in Entra ID."}
	}
	var device, user, free, other string
	for _, v := range inName {
		switch {
		case slices.Contains(fromDevice, v):
			device = v
		case slices.Contains(plainUser, v):
			user = v
		case slices.Contains(fromUser, v):
			free = v
		case v != varEntraID && v != varEntraIDToo && v != varIntuneID:
			other = v
		}
	}
	switch {
	case other != "":
		return open("VERNIMP does not know the variable {{" + other + "}}.")
	case device != "":
		return open("Somebody who holds the device can influence {{" + device + "}}, so the common name could be the ID of another device.")
	case free != "":
		return open("{{" + free + "}} comes from the directory and can hold characters that end the common name early, so no text around it is certain to stay.")
	case strings.Contains(variable.ReplaceAllString(name, ""), "@"):
		return Verdict{Class: ClassNotDeviceID, Reason: "The common name always contains an @, and a device ID never does."}
	}
	v := open("The common name has more than the ID of the device in it.")
	switch {
	case user != "":
		v = open("{{" + user + "}} comes from the directory and not from the device. Nothing in the format rules out that it looks like the ID of a device.")
	case len(inName) == 0:
		v = open("The common name is the same fixed text for every device.")
	case name == "{{"+varIntuneID+"}}":
		v = open("{{" + varIntuneID + "}} is the ID that Intune gives the device. It looks like the ID of Entra ID, but it is another one.")
	}
	v.name = name
	return v
}

// SubjectField is one field of a subject name format, with its keyword in
// capitals.
type SubjectField struct{ Key, Value string }

// subjectFields splits a custom text, or says why it cannot be read with
// certainty.
func subjectFields(custom string) (out []SubjectField, reason string) {
	if strings.TrimSpace(custom) == "" {
		return nil, "The subject name format is custom, but Microsoft Graph sent no text for it."
	}
	// Escaping, quoting, several values in one field and characters that nobody
	// sees, or that count as a space, can change where the common name ends.
	if strings.ContainsAny(custom, "\"\\+;#<>") || strings.ContainsFunc(custom, hidden) {
		return nil, "The subject name format has quotation marks, a backslash or other special characters, so it is not certain what the common name becomes."
	}
	for field := range strings.SplitSeq(custom, ",") {
		key, value, ok := strings.Cut(field, "=")
		if key = strings.ToUpper(strings.Trim(key, " ")); !ok || strings.Contains(value, "=") || !slices.Contains(fields, key) {
			return nil, "VERNIMP cannot read the subject name format with certainty."
		}
		if strayBraces(value) {
			return nil, "The subject name format has a variable that is not written as {{Name}}."
		}
		out = append(out, SubjectField{key, strings.Trim(value, " ")})
	}
	return out, ""
}

func hidden(r rune) bool { return r != ' ' && unicode.In(r, unicode.C, unicode.Z) }

func strayBraces(text string) bool {
	return strings.ContainsAny(variable.ReplaceAllString(text, ""), "{}")
}

// Subject returns the fields that this profile puts into a subject, or says why
// they cannot be read. Microsoft does not document what the ready-made formats
// contain exactly, so their common name is a variable that nobody knows.
func (p CertificateProfile) Subject() ([]SubjectField, string) {
	switch {
	case p.Format == formatCustom:
		return subjectFields(p.Custom)
	case p.FormatName == "":
		return nil, "VERNIMP does not know the subject name format of this profile."
	case p.Format == "commonNameIncludingEmail":
		return []SubjectField{{"CN", "{{CommonName}}"}, {"E", "{{EmailAddress}}"}}, ""
	}
	return []SubjectField{{"CN", "{{CommonName}}"}}, ""
}

// Variables returns the names of the variables in a text, and the text around
// them: one piece more than there are names.
func Variables(text string) (names, fixed []string) {
	return variablesOf(text), variable.Split(text, -1)
}

func variablesOf(text string) (out []string) {
	for _, m := range variable.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}
