package intune

import (
	"strings"
	"testing"
)

const (
	windowsProfile = "#microsoft.graph.windows81SCEPCertificateProfile"
	appleProfile   = "#microsoft.graph.iosScepCertificateProfile"
)

func TestClassifyCustomFormats(t *testing.T) {
	for _, c := range []struct {
		format string
		class  Class
		reason string // a part of it
	}{
		{"CN={{AAD_Device_ID}}", ClassDeviceID, "always the ID"},
		{"CN={{AzureADDeviceId}}", ClassDeviceID, "always the ID"},
		{"cn = {{AAD_Device_ID}} , OU=Laptops,O=Example", ClassDeviceID, "always the ID"},
		{"OU=scp_0123456789abcdef01234567,CN={{AAD_Device_ID}}", ClassDeviceID, "always the ID"},
		{"CN={{AAD_Device_ID}},OU={{DeviceId}}", ClassDeviceID, "always the ID"},

		{"CN={{UserName}}@users.example.test", ClassNotDeviceID, "always contains an @"},
		{"CN={{AAD_Device_ID}}@devices.example.test", ClassNotDeviceID, "always contains an @"},
		{"CN=kiosk@example.test", ClassNotDeviceID, "always contains an @"},

		// Whoever holds the device can set these.
		{"CN={{DeviceName}}", ClassOpen, "influence {{DeviceName}}"},
		{"CN={{SerialNumber}}", ClassOpen, "influence {{SerialNumber}}"},
		{"CN={{Device_Serial}}", ClassOpen, "influence {{Device_Serial}}"},
		{"CN={{FullyQualifiedDomainName}}", ClassOpen, "influence {{FullyQualifiedDomainName}}"},
		{"CN={{WiFiMacAddress}}", ClassOpen, "influence {{WiFiMacAddress}}"},
		{"CN={{IMEINumber}}", ClassOpen, "influence {{IMEINumber}}"},
		{"CN={{UserName}}{{DeviceName}}", ClassOpen, "influence {{DeviceName}}"},
		{"CN={{AAD_Device_ID}},OU={{DeviceName}}", ClassOpen, "Another field holds {{DeviceName}}"},
		{"CN={{UserName}}@example.test,OU={{UserName}}", ClassOpen, "Another field holds {{UserName}}"},
		// An @ only in the value or in another field proves nothing.
		{"CN={{UserPrincipalName}}", ClassOpen, "comes from the directory"},
		{"CN={{EmailAddress}}", ClassOpen, "comes from the directory"},
		{"CN={{UserPrincipalName}}@example.test", ClassNotDeviceID, "always contains an @"},
		{"CN={{UserName}},E=a@example.test", ClassOpen, "comes from the directory"},
		{"CN={{DeviceId}}", ClassOpen, "another one"},
		{"CN=Device-{{AAD_Device_ID}}", ClassOpen, "more than the ID"},
		{"CN={{AAD_Device_ID}}{{AzureADDeviceId}}", ClassOpen, "more than the ID"},
		{"CN=0f0e0d0c-1b1a-4998-8776-554433221100", ClassOpen, "same fixed text"},
		{"CN=", ClassOpen, "same fixed text"},
		{"CN={{Something_New}}", ClassOpen, "does not know the variable"},
		{"CN={{Something_New}}@example.test", ClassOpen, "does not know the variable"},
		{"CN={{aad_device_id}}", ClassOpen, "does not know the variable"}, // the case is documented one way only
		{"CN={{username}}@example.test", ClassOpen, "does not know the variable"},
		// These values can hold a comma or a plus sign, or the device chooses them.
		{"CN={{SurName}}@example.test", ClassOpen, "end the common name early"},
		{"CN={{EmailAddress}}@example.test", ClassOpen, "end the common name early"},
		{"CN={{DeviceName}}@example.test", ClassOpen, "influence {{DeviceName}}"},
		{"OU=Laptops", ClassOpen, "no common name"},

		{"", ClassUnknown, "sent no text"},
		{"  ", ClassUnknown, "sent no text"},
		{"CN={{AAD_Device_ID}},CN={{DeviceName}}", ClassUnknown, "more than one"},
		{"CN={{AAD_Device_ID}},cn=x@example.test", ClassUnknown, "more than one"},
		{"CN={{OnPrem_Distinguished_Name}}", ClassUnknown, "several fields"},
		{"CN={{AAD_Device_ID}},OU={{OnPrem_Distinguished_Name}}", ClassUnknown, "several fields"},
		{"{{OnPrem_Distinguished_Name}}", ClassUnknown, "cannot read"},
		{`CN={{UserName}}\,OU=x@example.test`, ClassUnknown, "special characters"},
		{`CN="{{UserName}}@example.test"`, ClassUnknown, "special characters"},
		{"CN={{AAD_Device_ID}}+OU=x", ClassUnknown, "special characters"},
		{"CN={{AAD_Device_ID}};OU=x", ClassUnknown, "special characters"},
		{"CN=#0c0161", ClassUnknown, "special characters"},
		{"CN={{AAD_Device_ID}}\u200b", ClassUnknown, "special characters"},
		{"CN={{AAD_Device_ID}}\n", ClassUnknown, "special characters"},
		{"CN={{AAD_Device_ID}},", ClassUnknown, "cannot read"},
		{"CN=a=b@example.test", ClassUnknown, "cannot read"},
		{"CN={{AAD_Device_ID}},2.5.4.3=x", ClassUnknown, "cannot read"},
		{"CN\u00a0={{AAD_Device_ID}}", ClassUnknown, "cannot read"},
		{"CN={AAD_Device_ID}", ClassUnknown, "not written as"},
		{"CN={{ AAD_Device_ID }}", ClassUnknown, "not written as"},
		{"CN={{{AAD_Device_ID}}}", ClassUnknown, "not written as"},
	} {
		v := Classify(windowsProfile, "user", "custom", c.format)
		if v.Class != c.class || !strings.Contains(v.Reason, c.reason) {
			t.Errorf("%q = %+v, want %s because %q", c.format, v, c.class, c.reason)
		}
		if settled := v.Class == ClassDeviceID || v.Class == ClassNotDeviceID; settled != (v.Remedy == "") {
			t.Errorf("%q: remedy %q does not fit %s", c.format, v.Remedy, v.Class)
		}
	}
}

func TestClassifyPresetsAndUnknownValues(t *testing.T) {
	for odataType, k := range kinds {
		for format := range k.formats {
			if format == formatCustom {
				continue
			}
			// The text of a profile that is not custom does not count.
			if v := Classify(odataType, "machine", format, "CN={{AAD_Device_ID}}"); v.Class != ClassOpen || v.Reason == "" || v.Remedy == "" {
				t.Errorf("%s %s = %+v", odataType, format, v)
			}
		}
		if v := Classify(odataType, "", "custom", "CN={{AAD_Device_ID}}"); v.Class != ClassDeviceID {
			t.Errorf("%s = %+v", odataType, v)
		}
	}
	for _, c := range [][2]string{
		{appleProfile, "commonNameAsAadDeviceId"}, // only the other enum has it
		{windowsProfile, ""}, {windowsProfile, "Custom"}, {windowsProfile, "3"}, {windowsProfile, "unknownFutureValue"},
		{"", "custom"}, {"#microsoft.graph.deviceConfiguration", "custom"}, {"#microsoft.graph.linuxScepCertificateProfile", "custom"},
		{"microsoft.graph.windows81SCEPCertificateProfile", "custom"},
	} {
		if v := Classify(c[0], "machine", c[1], "CN={{AAD_Device_ID}}"); v.Class != ClassUnknown || v.Remedy == "" {
			t.Errorf("%q %q = %+v", c[0], c[1], v)
		}
	}
}

// What Microsoft documents about variables, by platform and type of certificate.
func TestClassifyKnowsWhatIsSupported(t *testing.T) {
	const (
		aosp    = "#microsoft.graph.aospDeviceOwnerScepCertificateProfile"
		private = "#microsoft.graph.androidWorkProfileScepCertificateProfile"
		company = "#microsoft.graph.androidDeviceOwnerScepCertificateProfile"
	)
	for _, c := range []struct {
		kind, store, format string
		class               Class
	}{
		{windowsProfile, "user", "CN={{UserName}}@example.test", ClassNotDeviceID},
		{windowsProfile, "machine", "CN={{UserName}}@example.test", ClassUnknown},
		{windowsProfile, "machine", "CN={{username}}@example.test", ClassUnknown},
		{windowsProfile, "machine", "CN={{AAD_Device_ID}},OU={{UserName}}", ClassUnknown},
		{windowsProfile, "", "CN={{UserName}}@example.test", ClassUnknown},
		{windowsProfile, "unknownFutureValue", "CN={{UserName}}@example.test", ClassUnknown},
		// Variables of the device are for both.
		{windowsProfile, "user", "CN={{AAD_Device_ID}}", ClassDeviceID},
		{windowsProfile, "", "CN={{AAD_Device_ID}}", ClassDeviceID},
		{windowsProfile, "user", "CN={{DeviceName}}", ClassOpen},
		{windowsProfile, "machine", "CN={{FullyQualifiedDomainName}}", ClassOpen},
		{appleProfile, "machine", "CN={{FullyQualifiedDomainName}}", ClassUnknown},
		{aosp, "user", "CN={{OnPremisesSamAccountName}}", ClassUnknown},
		{aosp, "user", "CN={{UserName}}@example.test,OU={{Department}}", ClassUnknown},
		{aosp, "user", "CN={{UserName}}@example.test", ClassNotDeviceID},
		{windowsProfile, "user", "CN={{OnPremisesSamAccountName}}", ClassOpen},
		{private, "machine", "CN={{SerialNumber}}", ClassUnknown},
		{company, "machine", "CN={{SerialNumber}}", ClassOpen},
	} {
		if v := Classify(c.kind, c.store, "custom", c.format); v.Class != c.class || v.Reason == "" {
			t.Errorf("%s %q %s = %+v, want %s", c.kind, c.store, c.format, v, c.class)
		}
	}
}

// Only a name that can never be fixed text with a device ID behind it leaves
// the issuing of a profile without a list alone.
func TestWhatKeepsOutOfADeviceName(t *testing.T) {
	for format, want := range map[string]bool{
		"CN={{AAD_Device_ID}}": true, "CN={{DeviceId}}": true, "CN={{UserName}}@users.example.test": true,
		"CN={{DeviceName}}": false, "CN={{SerialNumber}}": false, "CN={{UserPrincipalName}}": false, "CN=fixed": false, "": false,
		"CN=x-{{AAD_Device_ID}}": false, "CN={{AAD_Device_ID}},O={{OnPrem_Distinguished_Name}}": false, "CN={{NewVariable}}": false,
		"CN={{DeviceId}}{{AAD_Device_ID}}": false,
	} {
		store := "machine"
		if strings.Contains(format, "User") {
			store = "user"
		}
		if got := Classify(windowsProfile, store, "custom", format); got.KeepsOut() != want {
			t.Errorf("%q = %v (%+v)", format, got.KeepsOut(), got)
		}
	}
	if Classify("#microsoft.graph.newScepCertificateProfile", "machine", "custom", "CN={{AAD_Device_ID}}").KeepsOut() {
		t.Error("an unknown kind keeps out")
	}
}
