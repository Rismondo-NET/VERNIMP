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
		{"CN=\u00a0{{UserName}}", ClassUnknown, "special characters"},
		{"CN={{UserName}}\u2003", ClassUnknown, "special characters"},
		{"CN={{UserPrincipalName}}\u3000vpn", ClassUnknown, "special characters"},
		{"CN={{AAD_Device_ID}},", ClassUnknown, "cannot read"},
		{"CN=a=b@example.test", ClassUnknown, "cannot read"},
		{"CN={{AAD_Device_ID}},2.5.4.3=x", ClassUnknown, "cannot read"},
		{"CN\u00a0={{AAD_Device_ID}}", ClassUnknown, "special characters"},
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

// Whether the common name of a profile can become the mark of a VERNIMP
// profile, a hyphen and a device ID. Only that ends the enrollment without a list.
func TestKeepsOutOfTheNamesWithAMark(t *testing.T) {
	const mark = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for _, c := range []struct {
		store, format string
		out           bool
	}{
		// Another VERNIMP profile, IDs and fixed text.
		{"machine", "CN=BBBBBBBBBBBBBBBBBBBBBBBBBB-{{AAD_Device_ID}}", true},
		{"machine", "CN=ABCDEFGHIJKLMNOPQRSTUVWXYB-{{AAD_Device_ID}}", true},
		{"machine", "CN={{AAD_Device_ID}}", true},
		{"machine", "CN={{AzureADDeviceId}},OU=Wi-Fi", true},
		{"machine", "CN={{DeviceId}}", true},
		{"machine", "CN=PC-{{AAD_Device_ID}}", true},
		{"machine", "CN=ABCDEF{{AAD_Device_ID}}", true}, // the first hyphen comes too early
		{"machine", "CN={{AAD_Device_ID}}-{{AzureADDeviceId}}", true},
		{"machine", "CN={{DeviceId}}{{AAD_Device_ID}}", true},
		{"machine", "CN={{DeviceId}}.devices.example.test", true},
		{"machine", "CN=wifi-client", true},
		{"machine", "CN=ABCDEFGH", true},
		{"machine", "CN=0f0e0d0c-1b1a-4998-8776-554433221100", true},
		// Names of users stay where they are, so fixed text beside them decides.
		{"user", "CN={{UserName}}@users.example.test", true},
		{"user", "CN=VPN-{{UserName}}", true},
		{"user", "CN={{UserName}}-vpn", true},
		{"user", "CN=VPN {{UserName}}", true},
		{"user", "CN={{UserName}} vpn", true},
		{"user", "CN={{UserName}} ab", true}, // a space inside stays
		{"user", "CN={{UserName}}.{{AAD_Device_ID}}", true},

		// The mark itself.
		{"machine", "CN=" + mark + "-{{AAD_Device_ID}}", false},
		{"machine", "CN=" + strings.ToLower(mark) + "-{{DeviceId}}", false},
		{"machine", "CN=" + mark + "-0f0e0d0c-1b1a-4998-8776-554433221100", false},
		{"machine", "CN=ABCDEFGHIJKLMNOPQR{{AAD_Device_ID}}", false}, // in doubt no
		{"user", "CN=ABCD{{UserName}}", false},
		{"user", "CN=" + mark + "-{{UserName}}", false},
		// An ID can be missing, and a space can be cut off.
		{"user", "CN={{AAD_Device_ID}}{{UserName}}", false},
		{"user", "CN={{DeviceId}}{{UserPrincipalName}}", false},
		{"user", "CN={{AAD_Device_ID}} {{UserName}}", false},
		{"user", "CN=\u00a0{{UserName}}", false},
		{"user", "CN={{UserName}}\u2003", false},
		{"user", "CN={{UserPrincipalName}}\u3000vpn", false},
		// Free text: a device has 63 characters for its name, and so has the form.
		{"machine", "CN={{DeviceName}}", false},
		{"machine", "CN=PC-{{DeviceName}}", false}, // a comma in the value ends the name early
		{"machine", "CN={{DeviceName}}.example.test", false},
		{"machine", "CN={{FullyQualifiedDomainName}}", false},
		{"machine", "CN={{SerialNumber}}", false},
		{"machine", "CN={{IMEI}}", false},
		{"machine", "CN={{AAD_Device_ID}},OU={{DeviceName}}", false},
		{"machine", "CN=BBBBBBBBBBBBBBBBBBBBBBBBBB-{{DeviceName}}", false},
		{"user", "CN={{UserName}}", false},
		{"user", "CN={{UserPrincipalName}}", false},
		{"user", "CN={{UserName}},E={{EmailAddress}}", false},
		{"user", "CN={{UserName}}-ab", false},
		{"user", "CN={{UserName}}-{{AAD_Device_ID}}", false},
		{"user", "CN=VPN-{{SurName}}", false},
		// What nobody can judge.
		{"machine", "CN={{Something_New}}", false},
		{"machine", "CN=PC-{{Something_New}}", false},
		{"machine", "CN=PC-{{UserName}}", false}, // not supported there
		{"machine", "CN=", false},
		{"machine", "OU=Laptops", false},
		{"machine", "", false},
		{"machine", "CN=PC-1,CN={{DeviceName}}", false},
		{"machine", "CN={{AAD_Device_ID}},O={{OnPrem_Distinguished_Name}}", false},
		{"machine", `CN="PC-1"`, false},
	} {
		if v := Classify(windowsProfile, c.store, "custom", c.format); v.KeepsOut(mark) != c.out {
			t.Errorf("%q in a %s certificate: out = %v, %+v", c.format, c.store, !c.out, v)
		}
	}
	for format := range otherFormats {
		if v := Classify(windowsProfile, "machine", format, ""); v.KeepsOut(mark) {
			t.Errorf("the preset %s: %+v", format, v)
		}
	}
	if Classify("#microsoft.graph.newScepProfile", "machine", "custom", "CN={{AAD_Device_ID}}").KeepsOut(mark) {
		t.Error("a kind of profile that nobody knows")
	}
}
