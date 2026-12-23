package workerchan

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/linuxservices"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan/linuxbinding"
)

const linuxServicesSample = `{"status":"partial","services":[{"id":"postgresql","label":"PostgreSQL","unit":"postgresql@17-main.service","state":"running",
"reasons":["variable"],"action":"reload","check":"postgresql_starttls","port":5432,"uses":[{"config":"/etc/postgresql/17/main/postgresql.conf","line":108,
"layout":"separate","state":"read","certificate":"/etc/tls-example/db.crt","key":"/etc/tls-example/db.key","fingerprint":"FP",
"certificate_file":{"uid":0,"gid":0,"mode":"0644"},"key_file":{"uid":0,"gid":113,"mode":"0640"},"names":["db.example.test"],"port":5432,
"kind":"generic_unit","blockers":["path_not_allowed","unit_not_allowed"]}]}]}`

func linuxServicesReport(services string) Report {
	return Report{Status: "ok", Result: json.RawMessage(`{"certificates":[],"bindings":[],"linux_services":` + strings.ReplaceAll(services, "FP", strings.Repeat("d", 64)) + `}`)}
}

func TestLinuxServicesReportValidation(t *testing.T) {
	t.Parallel()
	inspection := Operation{Kind: Inventory}
	if got, err := resultForLease(inspection, linuxServicesReport(linuxServicesSample), true); err != nil || !strings.Contains(got, `"linux_services":{"status":"partial"`) {
		t.Fatalf("valid report: %s, %v", got, err)
	}
	if _, err := resultForLease(inspection, linuxServicesReport(linuxServicesSample), false); !errors.Is(err, ErrInvalid) {
		t.Fatal("accepted services that were not requested")
	}
	for _, status := range []string{"off", "unavailable"} {
		if _, err := resultForLease(inspection, linuxServicesReport(`{"status":"`+status+`","services":[]}`), true); err != nil {
			t.Errorf("%s: %v", status, err)
		}
	}
	for name, change := range map[string][2]string{
		"no live check":           {`"check":"postgresql_starttls","port":5432`, `"check":"none"`},
		"unit of one instance":    {`"line":108`, `"line":108,"unit":"postgresql@16-main.service"`},
		"profile without a check": {`"kind":"generic_unit"`, `"kind":"unchecked_unit"`},
	} {
		body := strings.Replace(linuxServicesSample, change[0], change[1], 1)
		if _, err := resultForLease(inspection, linuxServicesReport(body), true); err != nil || body == linuxServicesSample {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string][2]string{
		"unknown check":         {`"check":"postgresql_starttls"`, `"check":"maybe"`},
		"unit of the use":       {`"line":108`, `"line":108,"unit":"a.service; id"`},
		"unknown field":         {`"line":108`, `"line":108,"content":"x"`},
		"unknown status":        {`"status":"partial"`, `"status":"fine"`},
		"off with services":     {`"status":"partial"`, `"status":"off"`},
		"unknown reason":        {`"variable"`, `"password=invented"`},
		"unknown blocker":       {`"unit_not_allowed"`, `"<b>"`},
		"unknown state":         {`"state":"running"`, `"state":"odd"`},
		"unknown layout":        {`"layout":"separate"`, `"layout":"odd"`},
		"service ID":            {`"id":"postgresql"`, `"id":"Post gres"`},
		"label markup":          {`"label":"PostgreSQL"`, `"label":"<b>"`},
		"no label":              {`"label":"PostgreSQL"`, `"label":""`},
		"unit":                  {`"unit":"postgresql@17-main.service"`, `"unit":"a.service; id"`},
		"command":               {`"action":"reload"`, `"action":"/bin/sh"`},
		"relative path":         {`"certificate":"/etc/`, `"certificate":"etc/`},
		"parent path":           {`"certificate":"/etc/`, `"certificate":"/etc/../`},
		"control character":     {`"certificate":"/etc/`, `"certificate":"/etc\n/`},
		"kind":                  {`"kind":"generic_unit"`, `"kind":"iis"`},
		"file mode":             {`"mode":"0640"`, `"mode":"4755"`},
		"negative owner":        {`"gid":113`, `"gid":-1`},
		"port":                  {`"line":108`, `"line":108,"port":70000`},
		"name":                  {`"db.example.test"`, `"user@example.test"`},
		"fingerprint":           {`"fingerprint":"FP"`, `"fingerprint":"abc"`},
		"container name":        {`"line":108`, `"line":108,"container":"a b"`},
		"missing uses":          {`"uses":[`, `"old_uses":[`},
		"case variant of a key": {`"services":[`, `"Services":[`},
	} {
		body := strings.Replace(linuxServicesSample, change[0], change[1], 1)
		if body == linuxServicesSample {
			t.Fatalf("%s: nothing changed", name)
		}
		report := linuxServicesReport(body)
		if ValidReportJSON(report.Result) {
			if _, err := resultForLease(inspection, report, true); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: accepted", name)
			}
		}
	}
	one := linuxServicesSample[strings.Index(linuxServicesSample, `{"id"`) : len(linuxServicesSample)-2]
	if _, err := resultForLease(inspection, linuxServicesReport(`{"status":"read","services":[`+one+`,`+one+`]}`), true); !errors.Is(err, ErrInvalid) {
		t.Error("accepted the same service twice")
	}
}

// The agent and the server name reasons, states and blockers separately, as
// they can have different versions. Here they must agree.
func TestLinuxServiceVocabulary(t *testing.T) {
	t.Parallel()
	for _, reason := range linuxservices.Reasons() {
		if !linuxReasonNames.MatchString(reason) {
			t.Errorf("unknown reason %q", reason)
		}
	}
	for _, row := range linuxservices.Catalogue() {
		if !linuxServiceID.MatchString(row.ID) || row.Blocker != "" && !linuxBlockerNames.MatchString(row.Blocker) ||
			!(&LinuxServices{Status: "read", Services: []LinuxService{{ID: row.ID, Label: row.Label, State: "absent", Uses: []LinuxServiceUse{}}}}).Valid() {
			t.Errorf("%s does not fit the report", row.ID)
		}
	}
	for _, state := range []string{linuxservices.StateRead, linuxservices.StateMissing, linuxservices.StateUnreadable, linuxservices.StatePassword,
		linuxservices.StateUnsupported, linuxservices.StateEmpty, linuxservices.StateIssuer, linuxservices.StateUnresolved} {
		if !linuxUseState.MatchString(state) {
			t.Errorf("unknown state %q", state)
		}
	}
	for _, layout := range []string{linuxservices.LayoutPEM, linuxservices.LayoutCombined, linuxservices.LayoutPKCS12, linuxservices.LayoutJKS, linuxservices.LayoutNSS, linuxservices.LayoutUnknown} {
		if !linuxUseLayout.MatchString(layout) {
			t.Errorf("unknown layout %q", layout)
		}
	}
}

func TestLinuxServicesAreOfferedToLinuxInspectionsOnly(t *testing.T) {
	t.Parallel()
	for _, linux := range []bool{true, false} {
		c, clk, p := newTestChannel(t)
		ctx := t.Context()
		poll := AgentPoll{}
		if linux {
			poll.Linux = &linuxbinding.HostScope{Arch: "amd64", Paths: []string{}, Units: []string{}}
		}
		if _, err := c.PollBinary(ctx, p, "1", "", poll); err != nil {
			t.Fatal(err)
		}
		eng := engine.New(c.DB, clk, c.Audit, slog.New(slog.NewTextHandler(io.Discard, nil)))
		eng.Concurrency = 1
		eng.Register(InspectionKind, c.InspectionHandler())
		if _, _, err := c.SubmitInspection(ctx, eng, p.id, "admin", "services"); err != nil {
			t.Fatal(err)
		}
		if err := eng.RunDue(ctx); err != nil {
			t.Fatal(err)
		}
		lease, err := c.PollBinary(ctx, p, "1", "", poll)
		if err != nil || lease.ID == "" || strings.Contains(lease.Features(), LinuxServicesFeature) != linux {
			t.Fatalf("linux %t: lease %+v, %v", linux, lease, err)
		}
		report := linuxServicesReport(linuxServicesSample)
		report.ID, report.Lease = lease.ID, lease.Lease
		if err := c.Report(ctx, p, report); linux && err != nil || !linux && !errors.Is(err, ErrInvalid) {
			t.Fatalf("linux %t: report %v", linux, err)
		}
	}
}
