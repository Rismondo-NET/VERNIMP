package workerchan

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func directorySample() DirectoryResult {
	return DirectoryResult{
		Certificates: [][]byte{{0x30, 0x00}},
		Authorities:  []DirectoryCA{{Config: `ca.example.test\Example CA`, Name: "Example CA", Certificates: []int{0}, Templates: []string{"Web", "Missing"}}},
		Templates: []DirectoryTemplate{{Name: "Web", DisplayName: "Web Server – Büro", NameFlags: 1, KeyUsage: 0xa0, MinKeySize: 2048,
			Usages: []string{"1.3.6.1.5.5.7.3.1"}, ValiditySeconds: 63072000, RenewalSeconds: 3628800, Enroll: "yes"}},
	}
}

func directoryReport(raw []byte) error {
	_, err := resultForLease(Operation{Kind: ADCSDirectory}, Report{Status: "ok", Result: raw}, false)
	return err
}

func TestDirectoryResultAcceptsWhatWindowsReports(t *testing.T) {
	r := directorySample()
	r.Templates[0].NameFlags = -2130706432 // directory integers are signed
	raw, _ := json.Marshal(r)
	if err := directoryReport(raw); err != nil {
		t.Fatal(err)
	}
	if err := directoryReport([]byte(`{"authorities":[],"templates":[],"certificates":[],"truncated":false}`)); err != nil {
		t.Fatalf("a forest without a CA is a valid answer: %v", err)
	}
}

func TestDirectoryResultRefusesHostileData(t *testing.T) {
	for name, change := range map[string]func(*DirectoryResult){
		"control character":     func(r *DirectoryResult) { r.Templates[0].DisplayName = "Web\nServer" },
		"right-to-left":         func(r *DirectoryResult) { r.Templates[0].DisplayName = "Web\u202eServer" },
		"zero width":            func(r *DirectoryResult) { r.Authorities[0].Name = "Exam\u200bple" },
		"line separator":        func(r *DirectoryResult) { r.Authorities[0].Name = "Exam\u2028ple" },
		"empty name":            func(r *DirectoryResult) { r.Templates[0].Name = "" },
		"long name":             func(r *DirectoryResult) { r.Templates[0].DisplayName = strings.Repeat("a", 257) },
		"config without a CA":   func(r *DirectoryResult) { r.Authorities[0].Config = "ca.example.test" },
		"config with an option": func(r *DirectoryResult) { r.Authorities[0].Config = `-config\CA` },
		"config with format":    func(r *DirectoryResult) { r.Authorities[0].Config = "ca.example.test\\Exam\u202eple" },
		"certificate index":     func(r *DirectoryResult) { r.Authorities[0].Certificates = []int{1} },
		"negative index":        func(r *DirectoryResult) { r.Authorities[0].Certificates = []int{-1} },
		"large certificate":     func(r *DirectoryResult) { r.Certificates[0] = make([]byte, directoryCertificate+1) },
		"empty certificate":     func(r *DirectoryResult) { r.Certificates[0] = []byte{} },
		"many certificates":     func(r *DirectoryResult) { r.Certificates = make([][]byte, directoryCertificates+1) },
		"many CAs": func(r *DirectoryResult) {
			for i := range directoryCAs {
				r.Authorities = append(r.Authorities, DirectoryCA{Config: fmt.Sprintf(`ca%d.example.test\CA`, i), Name: "CA"})
			}
		},
		"many templates": func(r *DirectoryResult) {
			for i := range directoryTemplates {
				next := r.Templates[0]
				next.Name = fmt.Sprintf("T%d", i)
				r.Templates = append(r.Templates, next)
			}
		},
		"same CA twice":       func(r *DirectoryResult) { r.Authorities = append(r.Authorities, r.Authorities[0]) },
		"same template twice": func(r *DirectoryResult) { r.Templates = append(r.Templates, r.Templates[0]) },
		"usage is no OID":     func(r *DirectoryResult) { r.Templates[0].Usages = []string{"serverAuth"} },
		"many usages":         func(r *DirectoryResult) { r.Templates[0].Usages = make([]string, 33) },
		"algorithm text":      func(r *DirectoryResult) { r.Templates[0].KeyAlgorithm = "<b>RSA</b>" },
		"enroll value":        func(r *DirectoryResult) { r.Templates[0].Enroll = "maybe" },
		"negative validity":   func(r *DirectoryResult) { r.Templates[0].ValiditySeconds = -1 },
		"key usage range":     func(r *DirectoryResult) { r.Templates[0].KeyUsage = 1 << 20 },
		"local pair":          func(r *DirectoryResult) { r.LocalPairs = []DirectoryPair{{CAConfig: "x", Template: "Web"}} },
	} {
		r := directorySample()
		change(&r)
		raw, _ := json.Marshal(r)
		if err := directoryReport(raw); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s was accepted: %v", name, err)
		}
	}
	for name, raw := range map[string]string{
		"not JSON": `{`, "null": `null`, "missing lists": `{}`, "unknown field": `{"authorities":[],"templates":[],"certificates":[],"truncated":false,"command":"x"}`,
		"list of null": `{"authorities":null,"templates":[],"certificates":[],"truncated":false}`,
	} {
		if err := directoryReport([]byte(raw)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestDirectoryOperationTakesNoArguments(t *testing.T) {
	if err := (Operation{Kind: ADCSDirectory}).Validate(); err != nil {
		t.Fatal(err)
	}
	for _, o := range []Operation{
		{Kind: ADCSDirectory, Fingerprint: strings.Repeat("a", 64)},
		{Kind: ADCSDirectory, Binding: &Binding{Kind: "iis"}},
		{Kind: ADCSDirectory, Enrollment: &EnrollmentOperation{}},
	} {
		if o.Validate() == nil {
			t.Errorf("accepted %+v", o)
		}
	}
}
