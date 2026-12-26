// Package renewalwindow calculates the default renewal window from validity.
package renewalwindow

import "time"

// Elapsed is the default target time since a certificate became valid, before
// applying the floor, ceiling, and any order or external CA information.
func Elapsed(validity time.Duration) time.Duration {
	if validity < 10*24*time.Hour {
		return validity / 2
	}
	return validity/3*2 + validity%3*2/3
}

// Headroom is the time left at the ordinary renewal date for a certificate
// with the configured full lifetime. A shortened leaf must leave this much
// time, or the administrator's requested lead time, for renewal to work. Lead
// time that such a certificate has no room for does not count: it renews at the
// ordinary date then (see lifecycle.overrideRange).
func Headroom(validity time.Duration, beforeDays int) time.Duration {
	const day = 24 * time.Hour
	if lead := time.Duration(beforeDays) * day; lead > 0 && lead < validity-max(validity/10, day) {
		return lead
	}
	return min(validity-validity/3, max(validity-Elapsed(validity), 3*day))
}
