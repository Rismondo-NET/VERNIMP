package cause

import (
	"strings"
	"time"
)

// DeliveryWindowClosed: the maintenance window of the consumer closed, or a
// blackout period began, before the service was changed.
const DeliveryWindowClosed = "delivery_window_closed"

func init() {
	registerSentences(map[string]func(Cause, bool) string{
		DeliveryWindowClosed: func(c Cause, _ bool) string {
			if c.Evidence["windowTooShort"] == true {
				return "The maintenance window is shorter than 15 minutes, so this change does not fit. Make it longer. Nothing was changed."
			}
			opens, _ := c.Evidence["opensAt"].(string)
			at, err := time.Parse(time.RFC3339, opens)
			if err != nil {
				return "The maintenance window of the system is closed, and VERNIMP cannot tell when it opens. Nothing was changed. Correct the window on the system."
			}
			if name, _ := c.Evidence["blackout"].(string); name != "" {
				what := "delivery"
				if c.Evidence["removal"] == true {
					what = "removal"
				}
				return "The blackout period “" + name + "” holds this " + what + ". Nothing was changed. It continues by itself at " + at.UTC().Format(time.RFC3339) + "."
			}
			return "The maintenance window closed before the service was changed. Nothing was changed. The delivery continues when the window opens at " + at.UTC().Format(time.RFC3339) + "."
		},
	})
}

// HeldNext is the next step for a delivery that a host holds. continues says that
// VERNIMP asks the host again by itself.
func HeldNext(continues bool) string {
	if continues {
		return "Repair the service on the computer as the cause says. VERNIMP asks the computer again and continues the delivery by itself."
	}
	return "Repair the service on the computer as the cause says. Then open the delivery and choose Check again."
}

// NeedsPerson reports a reason of a host that only a person ends. After a change
// was sent, it is not asked again and again.
func NeedsPerson(reason string) bool { return strings.HasPrefix(reason, "binding_nps_") }

// HeldServices are the causes with which a host holds one service, or waits for
// something about it, until a person has repaired it there. Asking again reads
// first and writes only when the cause is gone. A write that the host refused for
// a reason in the certificate or in the binding is not among them, and neither is
// any reason of Network Policy Server: somebody can have selected the former
// certificate by hand to let people sign in, so only a person continues there.
func HeldServices() []string {
	return []string{
		"binding_service_unreadable", "binding_service_changed", "binding_service_not_restored", "binding_service_stop_uncertain",
		"binding_service_down", "binding_service_dependents", "binding_service_restart_left", "binding_service_settings_changed",
		"binding_service_blocked", "binding_service_unfinished", "binding_federation_unavailable",
		"binding_adfs_farm_unreadable", FederationNodeNotReady, "binding_adfs_node_differs", "binding_adfs_record_missing",
		FederationNodeRestricted, FederationNodeShortName,
		"binding_exchange_shell", "binding_exchange_not_used", "binding_exchange_untrusted", "binding_exchange_loses", "binding_exchange_moves",
		"binding_exchange_unclear", "binding_exchange_named", "binding_exchange_internal", "binding_exchange_unexpected", "binding_exchange_no_answer", "binding_exchange_not_back",
		"binding_exchange_unreadable", "binding_exchange_record_missing",
	}
}
