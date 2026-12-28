package notify

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Page names as the console's menu writes them. The catalogue names a page by
// its address, so a text can never keep the name of a page that was renamed.
var pageNames = map[string]string{
	"alerts":                 "Alerts",
	"approvals":              "Approvals",
	"discovery/scan-jobs":    "Discovery, Scans",
	"discovery/sources":      "Discovery, Networks and logs",
	"history":                "Activity, History",
	"settings/address":       "Settings, Console address",
	"settings/backup":        "Settings, Backup",
	"settings/ca":            "Settings, Certificate authorities",
	"settings/devices":       "Settings, Device addresses",
	"settings/dns":           "Settings, DNS providers",
	"settings/installation":  "Settings, Installation alerts",
	"settings/notifications": "Settings, Notifications",
	"settings/scep":          "Settings, SCEP and EST",
	"settings/secret-stores": "Settings, Secret stores",
	"settings/server":        "Settings, Server settings",
	"settings/signin":        "Settings, Sign-in",
	"settings/tenants":       "Settings, Tenants",
	"settings/updates":       "Settings, Platform updates",
}

// A tenant does not have the pages for the server itself. What needs one of
// them links to the alert list instead and names who can act.
var (
	serverPages     = []string{"settings/address", "settings/server"}
	tenantPageNames = map[string]string{"settings/updates": "Settings, Agent updates"}
	tenantNext      = map[string]string{
		"ssh_check_failed":            "Ask a tenant administrator to review the SSH check job and run it again.",
		"ssh_host_key_changed":        "Ask a tenant administrator to verify the SSH host key on the server before changing the saved fingerprint.",
		cause.ErasureLedgerInvalid:    "Ask the server administrator to restore the latest intact copy of the record. The runbook has the steps under Certificate key erasure.",
		cause.ErasureWALUnconfirmed:   "VERNIMP tries again at the next start. If the alert stays open, ask the server administrator to check for other programs reading the tenant's database.",
		"validation_listener_closed":  askServer + "check the port of the validation listener. VERNIMP tries again every 30 seconds.",
		"listener_names_waiting":      "Ask a platform administrator to allow or refuse the names. The certificates continue by themselves.",
		"console_certificate_places":  "Ask a platform administrator to keep or remove the permit of each system.",
		"est_listener_closed":         askServer + "check the port of the EST listener. VERNIMP tries again every 30 seconds.",
		"server_settings_not_applied": askServer + "review the settings that are not used.",
		"host_silent refused":         askServer + "allow the network of these computers for agents, or correct their address.",
		"host_silent everybody":       "Check the network between these computers and the server. If it works, ask the server administrator to check the address and port for agents.",
		cause.BackupStale:             askPlatform,
		cause.BackupRetention:         askPlatform,
		"backup_set_incomplete":       askPlatform,
		"backup_set_abandoned":        askPlatform,
		"console_certificate":         askServer + "check the console certificate.",
		"console_names":               askServer + "set a certificate that covers every name of the console.",
		"sign_in_certificate_expiry":  askServer + "check the certificate for sign-in with Microsoft.",
		cause.UpdateCheckFailed:       askServer + "check the updates of the installation.",
		cause.UpdateFailed:            askServer + "check the updates of the installation.",
		cause.UpdateForwardRetrying:   askServer + "check the updates of the installation.",
		cause.UpdateHoldStuck:         askServer + "check the updates of the installation.",
	}
)

const (
	askServer   = "Ask the server administrator to "
	askPlatform = "Ask a platform administrator to check the backup of the installation."
)

// conditionPages is the page for conditions that are not solved on the page of
// their object.
var conditionPages = map[string]string{
	cause.NameUnreachable:        "settings/dns",
	cause.DiscoveryScanRefused:   "discovery/sources",
	cause.CRLRestoreHold:         "settings/backup",
	cause.AgentUpdateSlotStalled: "settings/updates",
	cause.CAReissueWaits:         "settings/ca/reissue/", // and the CA
	"trusted_root_failed":        "settings/ca",
}

// issuanceNext is what to do about a failed order whose cause is a DNS provider
// or a certificate authority. The alert then leads to that profile.
var issuanceNext = map[string]string{
	cause.CredentialRejected + " dns": "Open [settings/dns] and choose {Replace credential}. Retry the order on the certificate only if it still needs attention.",
	cause.CredentialRejected + " ca":  "Open [settings/ca] and check the account and the credential of this certificate authority. Then retry the order on the certificate.",
	cause.DNSProviderAuth:             "Open [settings/dns] and choose {Replace credential}, or give it access to the zone. Retry the order on the certificate only if it still needs attention.",
	cause.DNSKeyRejected:              "Open [settings/dns] and check the name, the algorithm and the secret of the TSIG key. Retry the order on the certificate only if it still needs attention.",
	cause.DNSProviderUnreachable:      "Open [settings/dns] and choose {Test}. When the provider answers, retry the order on the certificate.",
	cause.DNSProviderUnavailable:      "Open [settings/dns] and choose {Test}. When the provider answers, retry the order on the certificate.",
	cause.IssuanceAddressRefused:      "Open the profile and check its address. Then retry the order on the certificate.",
}

// issuanceProfile is the profile that made an order fail, from the evidence of
// the alert: its page and the next step there. Both are empty without one.
func issuanceProfile(detail map[string]any) (route, next string) {
	code := stringField(detail, "profileCause")
	ev, _ := detail["profileEvidence"].(map[string]any)
	next = issuanceNext[code]
	if id := stringField(ev, "dnsProfileId"); id != "" {
		return "settings/dns?profile=" + url.QueryEscape(id), cmp.Or(next, issuanceNext[code+" dns"])
	}
	if id := stringField(ev, "caProfileId"); id != "" {
		return "settings/ca?profile=" + url.QueryEscape(id), cmp.Or(next, issuanceNext[code+" ca"])
	}
	return "", ""
}

var pageMark = regexp.MustCompile(`\[([a-z/-]+)\]`)
var actionMark = regexp.MustCompile(`\{([^{}]+)\}`)

// written puts the names of pages and buttons into a text of the catalogue.
func written(text string, tenant bool) string {
	text = pageMark.ReplaceAllStringFunc(text, func(mark string) string {
		return pageName(strings.Trim(mark, "[]"), tenant)
	})
	return actionMark.ReplaceAllString(text, "$1")
}

// serverPage says whether route is this page or one of its parts.
func serverPage(page, route string) bool {
	return route == page || strings.HasPrefix(route, page+"/")
}

func pageName(page string, tenant bool) string {
	page, _, _ = strings.Cut(page, "?")
	if serverPage("settings/server", page) {
		page = "settings/server"
	}
	if name := tenantPageNames[page]; tenant && name != "" {
		return name
	}
	return pageNames[page]
}

// DeliveryOnly says whether an approval is missing for deliveries alone. The
// console reads that from the gaps stored with the alert, a message from the
// action it is told.
func DeliveryOnly(detail map[string]any) bool {
	missing, _ := detail["missing"].([]any)
	for _, item := range missing {
		if gap, _ := item.(map[string]any); gap["action"] != "deliver" {
			return false
		}
	}
	return len(missing) > 0 || stringField(detail, "action") == "deliver"
}

// explain finds the entry of a condition. An entry for the object's type, for
// an approval that only deliveries lack, or for a renewal that waits because of
// recent orders while no clock is wrong, goes before the general one.
func explain(code, kind string, detail map[string]any) (explanation, bool) {
	if code == cause.Expiring && kind == "certificate" && stringField(detail, "deviceRenewal") != "" {
		return deviceExpiry(stringField(detail, "deviceRenewal"), detail["ended"] == true), true
	}
	if code == ApprovalDue && DeliveryOnly(detail) {
		kind = "deliver"
	}
	if code == cause.ClockOffset && stringField(detail, "reason") == "order_limit" && stringField(detail, "difference") == "" {
		kind = "orders"
	}
	if detail["ended"] == true {
		kind = "ended"
	}
	if stringField(detail, "blackout") != "" {
		kind = "blackout"
	}
	if code == "delivery_window_invalid" && stringField(detail, "certificateId") != "" {
		kind = "place"
	}
	if e, ok := explanations[code+" "+kind]; ok {
		return e, true
	}
	e, ok := explanations[code]
	if code == "scep_acme_withheld" {
		e.summary = cause.DeviceCertificateReason(stringField(detail, "reason"))
		if n, err := strconv.Atoi(stringField(detail, "number")); err == nil && n > 0 {
			e.summary += " VERNIMP withheld version " + strconv.Itoa(n) + " from the device."
		}
	}
	return e, ok
}

func deviceExpiry(reason string, ended bool) explanation {
	title := "Device certificate expires soon"
	if ended {
		title = "Device certificate expired"
	}
	switch reason {
	case "intune_pending", "intune_failed":
		summary := "VERNIMP is holding the new certificate because the report to Intune is pending."
		next := "Check Enrollments for the retry result and check the connection to Intune."
		if reason == "intune_failed" {
			summary = "Intune did not accept the report. VERNIMP cannot return the new certificate."
			next = "Check Enrollments, then sync the device in Intune for a new challenge. If the profile no longer uses Intune, enroll the device again."
		}
		if ended {
			summary = "The last certificate available to the device ended. " + summary
		}
		return explanation{title, summary, next}
	case "disabled", "missing_ca":
		summary, next := "The enrollment profile is off.", "Check whether the device still needs the profile before enabling it."
		if reason == "missing_ca" {
			summary, next = "The issuing CA has no active signing certificate.", "Check the CA and let the device retry when it can issue again."
		}
		if ended {
			summary = "The device certificate ended without a replacement. " + summary
		}
		return explanation{title, summary, next}
	}
	if ended {
		next := "Enroll the device again. It cannot renew with an expired certificate."
		if reason == "intune" {
			next = "Check the profile assignment in Intune and sync the device for a new challenge."
		}
		return explanation{title, "The device certificate ended without a replacement.", next}
	}
	switch reason {
	case "enroll_again":
		return explanation{title, "The profile does not allow a renewal that uses the existing certificate.", "Enroll the device again before the certificate expires."}
	case "early":
		return explanation{title, "The profile’s renewal window has not opened yet.", "Check that the device renews once the window opens. If it does not, check Enrollments."}
	case "intune":
		return explanation{title, "VERNIMP had no accepted replacement for this SCEP certificate, which is managed through Intune.", "Check Enrollments and the device’s profile assignment in Intune. Each renewal needs a new challenge."}
	case "est":
		return explanation{title, "VERNIMP had no accepted replacement for this EST certificate.", "Check Enrollments and early attempts. If no request arrived, check that the device signs with its current certificate’s key."}
	case "est_key":
		return explanation{title, "An EST handshake presented this certificate but failed to prove possession of its key. This does not identify the sender.", "Check that the device signs the handshake with its current certificate’s private key, even when requesting a new key. Also check Enrollments."}
	default:
		return explanation{title, "VERNIMP had no accepted replacement for this SCEP certificate.", "Check Enrollments and early attempts, then check renewal on the device."}
	}
}

// inTenant says whether the service belongs to one tenant of an installation.
func (s *Service) inTenant() bool { return s != nil && s.linkHint != "" }

// nextStep is what to do about a condition, for the installation or a tenant.
func (s *Service) nextStep(code, kind string, detail map[string]any) string {
	tenant := s.inTenant()
	if code == cause.IssuanceFailed {
		if _, next := issuanceProfile(detail); next != "" {
			return written(next, tenant)
		}
	}
	if next := tenantNext[code]; tenant && next != "" {
		return next
	}
	e, _ := explain(code, kind, detail)
	return written(e.next, tenant)
}

// page is where the next step is taken. route is the page of the object.
func (s *Service) page(ctx context.Context, q store.Querier, code string, o Object, route string, detail map[string]any) (string, error) {
	if elsewhere := conditionPages[code]; elsewhere != "" && o.Type != "ca_reissue" {
		route = elsewhere
	}
	switch code {
	case cause.Expiring:
		if profile := stringField(detail, "scepProfileId"); idPattern.MatchString(profile) {
			route = "settings/scep/" + url.PathEscape(profile)
		}
	case cause.IssuanceFailed:
		if profile, _ := issuanceProfile(detail); profile != "" {
			route = profile
		}
	case cause.CAReissueWaits:
		// The replacement of a selection has a page of its own.
		if o.Type != "ca_reissue" {
			route += url.PathEscape(o.ID)
		}
	case cause.PriorAtomicUploadUnresolved:
		if job := stringField(detail, "job"); idPattern.MatchString(job) {
			route = "jobs/" + url.PathEscape(job)
		}
	case cause.HostInspectOnly:
		var host string
		err := q.QueryRowContext(ctx, `SELECT h.id FROM consumers c JOIN worker_hosts h ON h.connection_id=c.connection_profile_id WHERE c.id=?`, o.ID).Scan(&host)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", err
		}
		if host != "" {
			route = "hosts/" + url.PathEscape(host)
		}
	}
	if s.inTenant() && (slices.ContainsFunc(serverPages, func(page string) bool { return serverPage(page, route) }) || tenantNext[code] != "") {
		return "alerts", nil
	}
	return route, nil
}

// Explanation is what the console shows of an alert. A message about the same
// alert uses the same words and leads to the same page.
type Explanation struct {
	Title, Summary, NextStep string
	// Page is the console page where the next step is taken, and PageName what
	// its button calls it. Both are empty when the object is gone.
	Page, PageName string
	// ObjectName is empty when nothing is left that names the object.
	ObjectName string
	Removed    bool
}

// Words returns the title and the summary of an alert. They need no database,
// unlike the page and the name of the object.
func Words(a store.Alert) (title, summary string) {
	code, _, _ := strings.Cut(a.Condition, ":")
	e, known := explain(code, a.ObjectType, a.RenewalEvidence)
	title, summary = e.title, e.summary
	if !known {
		title = sentenceCase(strings.ReplaceAll(code, "_", " "))
	}
	if summary == "" {
		summary = cause.Sentence(cause.Cause{Code: code}, false)
	}
	return title, summary
}

// Explain describes an alert for the console. The evidence that is stored with
// the alert can name the job or an object that is gone.
func (s *Service) Explain(ctx context.Context, q store.Querier, a store.Alert) (Explanation, error) {
	code, suffix, _ := strings.Cut(a.Condition, ":")
	out := Explanation{NextStep: s.nextStep(code, a.ObjectType, a.RenewalEvidence)}
	out.Title, out.Summary = Words(a)
	if out.NextStep == "" {
		out.NextStep = "Read the details of this alert. This version has no further advice for it."
	}
	o := Object{Type: a.ObjectType, ID: a.ObjectID}
	object, err := describeObject(ctx, q, o, a.RenewalEvidence)
	if err != nil {
		return out, err
	}
	if object.name != a.ObjectID {
		out.ObjectName = object.name
	}
	if was := stringField(a.RenewalEvidence, "objectName"); out.ObjectName == "" && was != "" {
		out.ObjectName = display(was, 128)
	}
	if out.Removed = object.removed; out.Removed {
		// There is no page left to open, and nothing left to do there.
		out.NextStep = ""
		return out, nil
	}
	if a.ObjectType == CustomerReport {
		object.route += "/" + url.PathEscape(suffix)
	}
	if out.Page, err = s.page(ctx, q, code, o, object.route, a.RenewalEvidence); err != nil {
		return out, err
	}
	if code == "live_stale" || code == "live_expiring" || code == "delivery_window_expiry" {
		out.Page += "?binding=" + url.QueryEscape(suffix)
	}
	if code == cause.IssuanceFailed && a.ObjectType == "certificate" && a.State == "open" {
		problem := orderProblem(a.RenewalEvidence)
		if problem.Summary != "" {
			out.Summary = problem.Summary
		}
		if problem.Next != "" {
			out.NextStep = problem.Next
		}
		if problem.Page != "" {
			out.Page = problem.Page
		}
	}
	out.PageName = buttonName(out.Page, a.ObjectType, s.inTenant())
	return out, nil
}

// buttonName is how a button names the page: "Open connection", "Open backup".
func buttonName(page, kind string, tenant bool) string {
	if strings.HasPrefix(page, "settings/scep/") {
		return "enrollment profile"
	}
	name := pageName(page, tenant)
	if name == "" {
		for prefix, word := range map[string]string{"jobs/": "job", "hosts/": "agent", conditionPages[cause.CAReissueWaits]: "replacement", "certificates/replace/": "replacement"} {
			if strings.HasPrefix(page, prefix) {
				return word
			}
		}
		name = objectWord(kind)
	}
	if _, last, ok := strings.Cut(name, ", "); ok {
		name = last
	}
	if len(name) > 1 && strings.ToUpper(name[:2]) == name[:2] {
		return name
	}
	return strings.ToLower(name[:1]) + name[1:]
}

func sentenceCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
