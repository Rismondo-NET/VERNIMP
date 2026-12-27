package intune

import (
	"regexp"
	"strings"
	"unicode"
)

// Class says what a certificate profile of Intune can put into the common name
// of a request. It is information for an administrator. No decision about a
// certificate may rest on it: it describes a profile as it was when it was
// read, not the one that a challenge came from.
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
}

// kind is a documented type of a SCEP certificate profile.
type kind struct {
	platform string
	formats  map[string]string // the names of its own subjectNameFormat enum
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
		"#microsoft.graph.windows81SCEPCertificateProfile":          {"Windows", otherFormats},
		"#microsoft.graph.windowsPhone81SCEPCertificateProfile":     {"Windows Phone 8.1", otherFormats},
		"#microsoft.graph.androidScepCertificateProfile":            {"Android device administrator", otherFormats},
		"#microsoft.graph.androidForWorkScepCertificateProfile":     {"Android for Work", otherFormats},
		"#microsoft.graph.androidWorkProfileScepCertificateProfile": {"Android, personally owned with work profile", otherFormats},
		"#microsoft.graph.androidDeviceOwnerScepCertificateProfile": {"Android, corporate-owned", otherFormats},
		"#microsoft.graph.aospDeviceOwnerScepCertificateProfile":    {"Android (AOSP)", otherFormats},
		"#microsoft.graph.iosScepCertificateProfile":                {"iOS and iPadOS", appleFormats},
		"#microsoft.graph.macOSScepCertificateProfile":              {"macOS", appleFormats},
	}
)

const (
	formatCustom = "custom"

	varEntraID    = "AAD_Device_ID"
	varEntraIDToo = "AzureADDeviceId"
	varIntuneID   = "DeviceId"
	// varDirectoryName is replaced by a whole name with several fields, which can
	// bring a common name of its own.
	varDirectoryName = "OnPrem_Distinguished_Name"

	remedyDeviceID = "For device certificates, make the common name {{AAD_Device_ID}} and nothing else. For user certificates, add fixed text with an @ to the common name, for example CN={{UserName}}@users.example.test."
	remedyUnclear  = "Write the subject name format as plain fields with one common name, for example CN={{AAD_Device_ID}}, without quotation marks, backslashes or plus signs."
	remedyUnknown  = "Look at this profile in the Intune admin center."
)

// What Microsoft documents about the variables that a subject can hold. A person
// with access to the device can forge its properties. Names of users come from
// the directory.
var (
	fromDevice = []string{"DeviceName", "FullyQualifiedDomainName", "Device_Serial", "SerialNumber", "Device_IMEI", "IMEINumber", "IMEI", "MEID", "WiFiMacAddress"}
	fromUser   = []string{"UserName", "UserPrincipalName", "EmailAddress", "OnPremisesSamAccountName", "GivenName", "SurName"}

	// fields are the keywords of a subject. Another one could be read
	// differently by Intune.
	fields = []string{"CN", "E", "OU", "O", "L", "S", "ST", "C", "G", "SN", "T", "I", "DC", "STREET", "SERIALNUMBER", "TITLE", "GIVENNAME", "INITIALS", "EMAIL"}

	variable = regexp.MustCompile(`\{\{([A-Za-z0-9_]+)\}\}`)
)

func isOneOf(list []string, name string) bool {
	for _, known := range list {
		if strings.EqualFold(known, name) {
			return true
		}
	}
	return false
}

// Classify judges the type, the name of the format and the custom text of a
// profile, each exactly as Graph sent it. It has no other input and no effect.
// In doubt the answer is open or unknown.
func Classify(odataType, format, custom string) Verdict {
	k, ok := kinds[odataType]
	if !ok {
		return Verdict{ClassUnknown, "VERNIMP does not know this kind of profile.", remedyUnknown}
	}
	if _, ok := k.formats[format]; !ok {
		return Verdict{ClassUnknown, "VERNIMP does not know the subject name format of this profile.", remedyUnknown}
	}
	if format == formatCustom {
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

func open(reason string) Verdict { return Verdict{ClassOpen, reason, remedyDeviceID} }

func unclear(reason string) Verdict { return Verdict{ClassUnknown, reason, remedyUnclear} }

func classifyCustom(custom string) Verdict {
	if strings.TrimSpace(custom) == "" {
		return unclear("The subject name format is custom, but Microsoft Graph sent no text for it.")
	}
	// Escaping, quoting, several values in one field and characters that nobody
	// sees can change where the common name ends.
	if strings.ContainsAny(custom, "\"\\+;#<>") || strings.ContainsFunc(custom, func(r rune) bool { return unicode.In(r, unicode.C, unicode.Zl, unicode.Zp) }) {
		return unclear("The subject name format has quotation marks, a backslash or other special characters, so it is not certain what the common name becomes.")
	}
	name, count, others := "", 0, []string(nil)
	for field := range strings.SplitSeq(custom, ",") {
		key, value, ok := strings.Cut(field, "=")
		if key = strings.ToUpper(strings.Trim(key, " ")); !ok || strings.Contains(value, "=") || !isOneOf(fields, key) {
			return unclear("VERNIMP cannot read the subject name format with certainty.")
		}
		if strings.ContainsAny(variable.ReplaceAllString(value, ""), "{}") {
			return unclear("The subject name format has a variable that is not written as {{Name}}.")
		}
		if key == "CN" {
			count, name = count+1, strings.Trim(value, " ")
			continue
		}
		others = append(others, variablesOf(value)...)
	}
	inName := variablesOf(name)
	switch {
	case count > 1:
		return unclear("The subject name format has more than one common name.")
	case isOneOf(inName, varDirectoryName) || isOneOf(others, varDirectoryName):
		return unclear("{{" + varDirectoryName + "}} becomes several fields and can bring a common name of its own.")
	case count == 0:
		return open("The subject name format has no common name.")
	}
	for _, v := range others {
		if v != varEntraID && v != varEntraIDToo && v != varIntuneID {
			return Verdict{ClassOpen, "Another field holds {{" + v + "}}. Microsoft does not document that its value can never affect the common name.",
				"Remove that variable or put fixed text in its place."}
		}
	}
	if name == "{{"+varEntraID+"}}" || name == "{{"+varEntraIDToo+"}}" {
		return Verdict{Class: ClassDeviceID, Reason: "The common name is always the ID that the device itself has in Entra ID."}
	}
	var device, user, other string
	for _, v := range inName {
		switch {
		case isOneOf(fromDevice, v):
			device = v
		case isOneOf(fromUser, v):
			user = v
		case v != varEntraID && v != varEntraIDToo && v != varIntuneID:
			other = v
		}
	}
	switch {
	case other != "":
		return open("VERNIMP does not know the variable {{" + other + "}}.")
	case strings.Contains(variable.ReplaceAllString(name, ""), "@"):
		return Verdict{Class: ClassNotDeviceID, Reason: "The common name always contains an @, and a device ID never does."}
	case device != "":
		return open("Somebody who holds the device can influence {{" + device + "}}, so the common name could be the ID of another device.")
	case user != "":
		return open("{{" + user + "}} comes from the directory and not from the device. Nothing in the format rules out that it looks like the ID of a device.")
	case len(inName) == 0:
		return open("The common name is the same fixed text for every device.")
	case len(inName) == 1 && name == "{{"+varIntuneID+"}}":
		return open("{{" + varIntuneID + "}} is the ID that Intune gives the device. It looks like the ID of Entra ID, but it is another one.")
	}
	return open("The common name has more than the ID of the device in it.")
}

func variablesOf(text string) (out []string) {
	for _, m := range variable.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}
