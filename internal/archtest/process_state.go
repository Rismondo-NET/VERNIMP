package archtest

import (
	"go/ast"
	"go/token"
	"strings"
)

const RuleProcessState = "process-state"

// Default deny, even for named types, inferred constructors and scalar vars.
// The two ubiquitous static forms are checked against actual import paths.
func checkProcessState(path string, file *ast.File, imports map[string]string, add func(string, token.Pos, string)) {
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.VAR {
			continue
		}
		for _, spec := range gen.Specs {
			v := spec.(*ast.ValueSpec)
			for i, name := range v.Names {
				if name.Name == "_" {
					continue
				}
				if i < len(v.Values) && staticProcessValue(v.Values[i], imports) {
					continue
				}
				if !reviewedState(path, name.Name) {
					add(RuleProcessState, name.Pos(), "unreviewed package variable "+name.Name)
				}
			}
		}
	}
}

func staticProcessValue(expr ast.Expr, imports map[string]string) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	if !ok {
		return false
	}
	_, literal := constString(call.Args[0])
	return literal && (imports[pkg.Name] == "errors" && sel.Sel.Name == "New" || imports[pkg.Name] == "regexp" && sel.Sel.Name == "MustCompile")
}

// Each entry is an exact file and declaration, not permission to add state
// to a package. Entries must not start retaining cell inputs. In particular,
// the adapter factories below are not the instances they produce.
func reviewedState(path, name string) bool {
	names := map[string]string{
		// Coordination/cache exceptions, not general mutable registries.
		"internal/backup/schema.go":            "references",                                                                                          // embedded migration reference only; no snapshot or result
		"internal/scep/cms.go":                 "configure oidMessageType oidPKIStatus oidFailInfo oidSenderNonce oidRecipientNonce oidTransactionID", // CMS library defaults once, identical for the server and the lab
		"internal/adapters/builtin/builtin.go": "byType",                                                                                              // init-time factories
		"internal/cause/cause.go":              "sentences",                                                                                           // init-time formatters
		// Build identity, embedded files, fixed parsers and command defaults.
		"cmd/vernimp-agent/main_linux.go":   "version",
		"cmd/vernimp-agent/main_windows.go": "version",
		"cmd/vernimp-checkmk/main.go":       "sample",
		"cmd/vernimp-installer/main.go":     "version",
		"cmd/vernimpd/main.go":              "version commit",
		"deploy/agent_linux.go":             "AgentUnits",
		"worker/windows/embed.go":           "Files SetupFiles",
		"worker/windows/setup/embed.go":     "Page",
		"legal.go":                          "License Notice ThirdPartyNotices sourceAddress",
		"tools/winres/winres.go":            "machines",
		"internal/store/store.go":           "migrationFS",
		"internal/store/writer_order.go":    "checkWriters writing", // empty outside tests
		"internal/leafnames/names.go":       "label",
		// Protocol constants, problem templates, provider operations and schemas.
		"internal/acmeserver/http.go":                   "badNonce unauthorized missingAccount missingResource rateLimited pausedProblem internalProblem retiredCA",
		"internal/acmeserver/jws.go":                    "accountAlgorithms",
		"internal/acmeserver/service.go":                "encoding",
		"internal/adapters/entra/auth.go":               "jwtBase64",
		"internal/adapters/fortios/write.go":            "bindingKinds",
		"internal/adapters/hostagent/windows_places.go": "windowsPlaces",
		"internal/adapters/opnsense/binding.go":         "bindingKinds",
		"internal/adapters/opnsense/trust.go":           "leafStore caStore",
		"internal/adapters/packetfence/write.go":        "httpServices",
		"internal/adapters/proxmox/proxmox.go":          "products",
		"internal/adapters/redfish/redfish.go":          "standard profiles",
		"internal/adapters/routeros/routeros.go":        "places",
		"internal/adapters/routeros/write_cleanup.go":   "references",
		"internal/adapters/truenas/client.go":           "hostID certificates general",
		"internal/adapters/truenas/write.go":            "create selectUI restart",
		"internal/adcs/issuer.go":                       "confirmedFailureCauses",
		"internal/discovery/ct_identity.go":             "ctSCTList",
		"internal/discovery/findings.go":                "ctPoison",
		"internal/discovery/protocols.go":               "negotiators ldapRequest",
		"internal/dnsprovider/azuredns/azuredns.go":     "clouds",
		"internal/dnsprovider/cloudflare/cloudflare.go": "authCodes existsCodes",
		"internal/dnsprovider/recordapi/dnsimple.go":    "dnsimple",
		"internal/dnsprovider/recordapi/providers.go":   "digitalOcean vultr",
		"internal/dnsprovider/rfc2136/rfc2136.go":       "algorithms",
		"internal/internalca/internalca.go":             "localRanges",
		"internal/mailframe/frame.go":                   "source mark frame inline", // embedded files, a template and a pattern
		"internal/netguard/acme.go":                     "acmeIdentifierOID subjectAltNameOID",
		"internal/netguard/destination.go":              "privateNetworks destinationSpecialRanges",
		"internal/netguard/netguard.go":                 "ErrBlockedAddress ErrAddressPin ErrAddressOutside ErrPublicOnly ErrLoopback ErrPrivateOnly metadata cgnat thisNet nat64 siit sixToFour v4Compat localNAT64 teredo",
		"internal/netguard/reviewed.go":                 "ErrReviewedAddressClaimed",
		"internal/netguard/tenant.go":                   "ErrTenantNetwork",
		"internal/notify/catalogue.go":                  "pageNames serverPages tenantPageNames tenantNext conditionPages issuanceNext",
		"internal/notify/conditions.go":                 "explanations systemObjects objectWords objectQueries",
		"internal/notify/http_transport.go":             "trustedRoots",
		"internal/notify/installation.go":               "installationAlerts",
		"internal/notify/scope.go":                      "sharedObjects",
		"internal/notify/syslog.go":                     "sdEscape cefHeader cefValue",
		"internal/pki/import.go":                        "ErrPFXPassword",
		"internal/pki/request_csr.go":                   "requestSAN requestExtensions requestCommonName requestBasicConstraints enrollmentIgnoredExtensions",
		"internal/pki/purpose.go":                       "kdcAuthentication", // fixed EKU purpose OID
		"internal/issuingca/enrolled.go":                "subjectAltName emptySubject registrationAuthority",
		"internal/scep/adcs.go":                         "oidExtendedUsage oidSubjectKeyID oidSMIME oidApplications oidAccountSID oidExtensions oidStandard refusedAttributes refusedExtensions attested oidNameValue usageOIDs finalOrders ErrDeviceOrder",
		"internal/scep/deviceproof.go":                  "markedName markPattern errNoDeviceIdentity", // fixed patterns and a fixed answer
		"internal/scep/csr.go":                          "oidSAN oidBasicConstraints oidKeyUsage oidUPN subjectTypes",
		"internal/scep/est.go":                          "oidRSA oidEC curveOIDs rsaSizes",
		"internal/scep/intune.go":                       "reportable",
		"internal/scep/intune_names.go":                 "addressVariables labelVariables deviceIDVariables subjectOfIntune sharedSchemes",                 // names of Microsoft and of schemes, only read
		"internal/scep/intune_setup.go":                 "intuneSetup errIntuneExpired",                                                                    // embedded script, only read, and a fixed answer
		"internal/scep/intune/classify.go":              "appleFormats otherFormats kinds fromDevice fromUser plainUser notOnAOSP notOnWorkProfile fields", // names of Microsoft, only read
		"internal/scep/intune/intune.go":                "Codes",
		"internal/scep/managed.go":                      "managedKinds",
		"internal/scep/policy.go":                       "keyTypes curveTypes subjectFields publicOnly",
		"internal/templates/policy.go":                  "fields keyUsages extended extraExtended",
		"internal/vault/secret.go":                      "secretType slogValueType",
		// Policy tables, sentinel errors, defaults copied by value and formatters.
		"internal/agentproof/agentproof.go":           "Platforms",
		"internal/approval/approval.go":               "StandingActions objectTables allActions",
		"internal/approval/confirmation.go":           "confirmationRules",
		"internal/approval/enrollment_days.go":        "enrollmentGrants",
		"internal/approval/export_key.go":             "ErrExportKeyMCP",
		"internal/approval/initialize_binding.go":     "ErrInitializeBindingMCP ErrPreflightChanged ErrPreflightEvidenceUnavailable",
		"internal/app/contain.go":                     "passNames",
		"internal/app/shared_console.go":              "errSharedConsole",
		"internal/authn/accounts.go":                  "errRetired",
		"internal/authn/confirmation.go":              "confirmAgain",
		"internal/keystore/keystore.go":               "ErrHeld",
		"internal/authn/tenant_accounts.go":           "errProviderAccount errAccountUsedElsewhere ErrTenantBusy",
		"internal/authn/clientassert/clientassert.go": "b64",
		"internal/authn/directory/roles.go":           "roleOrder",
		"internal/authn/entraid/problem.go":           "messages",
		"internal/authz/authz.go":                     "grants",
		"internal/authz/teams.go":                     "teamActionMinimum",
		"internal/cacatalogue/catalogue.go":           "internalIssuance rows",
		"internal/cause/agent_refusals.go":            "agentFailureSentences",
		"internal/cause/connection.go":                "DeviceAddressCodes",
		"internal/cause/discovery.go":                 "discoverySentences",
		"internal/cause/worker.go":                    "hostRefusals hostReasons",
		"internal/engine/engine.go":                   "ErrPreviousSelection DefaultPolicy",
		"internal/engine/log_subject.go":              "logSubjects",
		"internal/lifecycle/clock.go":                 "clockStops",
		"internal/lifecycle/delivery_retire.go":       "deliveryReads",
		"internal/lifecycle/device_addresses.go":      "deviceOrder deviceEnvironments",
		"internal/lifecycle/device_requests.go":       "errRequestPending errDestinationUnavailable",
		"internal/lifecycle/issuer.go":                "errCollectFirst",
		"internal/lifecycle/issuingca_retire.go":      "retirementIgnores holdWords",
		"internal/issuingca/policy_change.go":         "usageWords",
		"internal/issuingca/policy_scope.go":          "errNotApproved",
		"internal/lifecycle/local_keys.go":            "errKeyReplaced errKeyStays",
		"internal/lifecycle/objects.go":               "environmentOrder",
		"internal/lifecycle/system_setup.go":          "errCertificateUnavailable errSetupChanged",
		"internal/lifecycle/team_actions.go":          "errPlaceUnavailable",
		"internal/lifecycle/tenant_networks.go":       "useNames",
		"internal/metrics/metrics.go":                 "labelEscape",
		"internal/monitor/probe.go":                   "findingCodes",
		"internal/httpapi/customer_reports.go":        "CustomerReportFiles customerReportTypes",
		"internal/reports/calendar.go":                "calendarText",
		"internal/app/settings.go":                    "listenerNames",
		"internal/app/settings_choice.go":             "consoleKeys",
		"internal/clock/clock.go":                     "begun",
		"internal/serversettings/keys.go":             "Definitions groupNames",
		"internal/reports/customer/build.go":          "internalConditions",
		"internal/reports/customer/devices.go":        "deviceStates", // fixed state order

		"internal/reports/customer/logo.go":   "svgElements svgPaint svgGeometry svgKnown",
		"internal/reports/customer/page.go":   "source page",
		"internal/reports/customer/render.go": "latin",
		"internal/reports/customer/say_de.go": "germanMonths germanDays",
		"internal/reports/customer/sends.go":  "retryWaits",
		"internal/reports/customer/text.go":   "texts",
		"internal/setupguide/coverage.go":     "coverage",
		"internal/setupguide/progress.go":     "order",
		"internal/store/models.go":            "Stages",
		"internal/store/table_classes.go":     "tableClasses",
		"internal/store/tenant_addresses.go":  "addressSources",
		"internal/windowscrl/status.go":       "stateOrder", // fixed state order

		"internal/workerchan/agent_update_causes.go":    "updateCauseSentences ErrAgentUpdateReleaseChanged ErrAgentUpdateReleaseHalted ErrAgentProofMissing",
		"internal/workerchan/agent_update_retry.go":     "agentOfferBackoff",
		"internal/workerchan/binding_initialization.go": "settledReads closedSetupReasons silentSetupReasons",
		"internal/workerchan/linuxbinding/binding.go":   "pemRoles",
		"internal/workerchan/reasons.go":                "reasonDetails",
		"internal/workerchan/windows_roles.go":          "windowsRoleNames",
		"internal/workerchan/protocol.go":               "windowsCoverage extraCoverage",
		"internal/workerchan/request_identity.go":       "windowsRequestKinds",
		// Static routes, templates, assets and backup availability function (test seam).
		"internal/httpapi/agent_packages.go":      "setupFiles setupKit agentPlatforms",
		"internal/httpapi/attention.go":           "certificateNeeds saidBy",
		"internal/httpapi/device_certificates.go": "deviceStates", // fixed state order
		"internal/httpapi/backup.go":              "externalBackupHookAvailable",
		"internal/httpapi/handlers_compliance.go": "complianceSource compliancePage",
		"internal/httpapi/handlers_history.go":    "historySource historyPage",
		"internal/httpapi/idempotent.go":          "idempotentCreates",
		"internal/httpapi/ldap_signin.go":         "ldapTestMessages",
		"internal/httpapi/lists.go":               "jobTitles jobStates jobSubject jobTable auditTable",
		"internal/httpapi/legal.go":               "legalSource legalTemplate legalCSP legalTexts",
		"internal/httpapi/refusal.go":             "refusalSource refusalTemplate refusalStyleHash refusalCSP",
		"internal/httpapi/route_scope.go":         "crossings tenantHandled",
		"internal/httpapi/server.go":              "DefaultLimits causeBundle causeBundleModified",
		"internal/httpapi/signin.go":              "browserRoutes",
		"internal/httpapi/snapshots.go":           "profileKeys",
		"internal/httpapi/worker.go":              "workerRoutes workerDownloads",
		// Standalone host tools: system paths, ownership, timing seam and unit lists.
		"internal/installer/bridge.go":      "v0117Required v0117UpdateRequired",
		"internal/installer/host.go":        "rootOwner",
		"internal/installer/preflight.go":   "serviceDirectives",
		"internal/installer/release.go":     "units updateRequired required",
		"internal/updater/helper.go":        "transactionDir runtimeDir configFile afterMove",
		"internal/updater/helper_set.go":    "productionKeys",
		"internal/updater/owner_linux.go":   "trustedOwner",
		"internal/updater/owner_windows.go": "trustedOwner",
		"internal/updater/system.go":        "timingOpened",
		"internal/updater/units.go":         "managedUnits",
		"internal/updater/updater.go":       "phases",
		"internal/updates/github.go":        "assetHosts",
		"internal/updates/trust_record.go":  "trustedOwner",
		// Host agent UI constants, OS procedures and a single Win32 callback thunk.
		"internal/agent/bridge_windows.go":            "bridgeThreadProcessID",
		"internal/agent/diagnostic_window_windows.go": "noticeForeignTray noticeUnreadableTray noticeReplacedTray noticeStuckTray noticeOpenInspection noticeDeclined noticeLostDraft",
		"internal/agent/install_linux.go":             "linuxUnitNames linuxSystemPaths linuxSystemHost",
		"internal/agent/inventory_pane_windows.go":    "inventorySections",
		"internal/agent/inventory_request_windows.go": "draftServices",
		"internal/agent/request_windows.go":           "pipeClientProcess pipeClientSession",
		"internal/agent/submit_windows.go":            "trayDestinations",
		"internal/agent/tray.go":                      "statusPages",
		"internal/agent/tray_icon_windows.go":         "gdi32 createTrayDIB createTrayBitmap deleteTrayBitmap createTrayIcon freeTrayIcon traySystemMetrics traySystemColor traySystemParams",
		"internal/agent/tray_paint_windows.go":        "statusStock statusBrushColor statusTextColor statusBackColor statusBackMode statusText statusFill statusPixels statusSelect trayControlHook",
		"internal/agent/tray_panel_windows.go":        "traySend trayDialogMessage traySetText trayGetText trayEnable trayShow trayPlace trayFocus trayFocused trayRedraw trayClientRect statusType",
		"internal/agent/tray_windows.go":              "user32 shell32 kernel32 registerTrayClass unregisterTrayClass createTrayWindow destroyTrayWindow defTrayWindowProc getTrayMessage dispatchTrayMessage postTrayMessage postTrayQuit registerTrayMessage createTrayMenu appendTrayMenu destroyTrayMenu trackTrayMenu foregroundTrayWindow getTrayCursor trayMessageBox notifyIcon getNotifyIconRect openConsoleURL getTrayModule freeTrayConsole",
		"internal/agent/uninstall_linux.go":           "linuxInFlight",
		"internal/agent/uninstall_windows.go":         "shellExecuteEx",
		// Unshipped fixture definitions and architecture checker policy tables.
		"internal/devserver/fixtures.go":   "fixtureAdmin",
		"internal/devserver/scenarios.go":  "scenarios",
		"internal/devserver/updates.go":    "releaseStandIn",
		"internal/archtest/archtest.go":    "notShipped handlerReads testSeams intuneNamesFiles seamHomes fixedSeamNames fixedSeamFiles wallClock generic ctxDeadline",
		"internal/archtest/route_scope.go": "listenerFiles classifiedTypes scopeNames viaNames serveFuncs",
		"internal/archtest/tenancy.go":     "storeOwners",
		"internal/archtest/registered.go":  "registeredExceptions",
	}[path]
	for _, allowed := range strings.Fields(names) {
		if allowed == name {
			return true
		}
	}
	return false
}
