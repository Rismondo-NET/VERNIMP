package approval

import (
	"maps"
	"slices"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/authn"
)

// Every entry here interrupts people. Adding one needs a reason that holds
// although they signed in a moment ago.
func TestWhatAlwaysAsksAgain(t *testing.T) {
	t.Parallel()
	want := []string{
		ActionCertificateDelete, ConfirmAgainExtend, ActionExpiredKeyErase, ActionExportKey,
		"ldap.activate", "ldap.configure", "ldap.deactivate", "ldap.remove", "mcp.change_settings", "mcp.token_create", "mcp.token_scopes", RetentionChange,
		"sign_in.activate", "sign_in.configure", "sign_in.deactivate", "sign_in.prepare", "sign_out_others", "tenant.delete",
		authn.ChangePassword, authn.ChangeRole, "user.create", "user.enable", authn.ResetPassword, authn.RetireAccount, authn.DeleteAccount,
		ActionACMEActivate, ActionACMEEAB, ActionACMERenewGrant, ActionSCEPGrant, ActionCATemplateLogon, ActionTrustRoot, "access.configure", ServerSettingsAccess,
	}
	var got []string
	for _, action := range slices.Sorted(maps.Keys(ConfirmationRules())) {
		rule := RuleFor(action)
		if rule.Fresh != (rule.Why != "") {
			t.Errorf("%s: fresh %t with the reason %q", action, rule.Fresh, rule.Why)
		}
		if rule.Fresh {
			got = append(got, action)
		}
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("always ask again:\n%q\nwant\n%q", got, want)
	}
}

// Nobody may add an action that a person approves without deciding whether an
// open session is enough for it.
func TestEveryApprovedActionIsDecided(t *testing.T) {
	t.Parallel()
	covered := map[string]string{
		ActionIssue: "one order", ActionForceRenew: "one order", ActionReissueDeliver: "one order", ActionRenew: "ends with the certificate or its approval, and anybody can revoke it",
		ActionDeliver: "one delivery", ActionRetry: "one delivery", ActionRollback: "one delivery", ActionRollbackCompensating: "one delivery",
		ActionFirstDelivery: "one delivery", ActionImportExisting: "one certificate", ActionImportOnly: "one certificate", ActionRetireImport: "the copy on the device stays",
		ActionPair: "one binding", ActionPinChange: "the next connection shows whether it is right", ActionCredentialReplace: "the credential of a target, not of a person",
		ActionDeviceReplace: "one system, like adding it and approving its first delivery",
		ActionDNSTest:       "one test", ActionConfirmWorker: "one host that a person has looked at", ActionEnableWorkerDelivery: "one host, and it can be turned off",
		ActionAgentUpdate: "one host", ActionCAActivate: "one CA, and it can be paused", ActionADCSResubmit: "one request", ActionConfirmUploadNotApplied: "one delivery",
		ActionTemplateAssign: "one template of a CA, without logon", ActionCARevoke: "typed name", ActionCARetire: "one CA, and its key, lists and certificates stay", ActionCAPolicyChange: "one CA within the limits of its certificate, and it can be changed back", ActionUntrustRoot: "takes trust away, and it can be given again", ActionACMERevoke: "typed name",
	}
	for _, action := range allActions {
		if (covered[action] == "") == !RuleFor(action).Fresh {
			t.Errorf("%s: say in confirmationRules that it always asks, or here why the sign-in covers it", action)
		}
	}
	for action := range covered {
		if !slices.Contains(allActions, action) {
			t.Errorf("%s is no action", action)
		}
	}
}
