// Package loopbackguard is the one place outside the tests that makes a guard
// reach loopback, for the development server's stand-in of a fixed-host
// service (Microsoft Entra Application Proxy).
//
// A fixed-host connection cannot carry the loopback allowance a lab device has,
// and its double can only listen on loopback, so the e2e tests set the test
// seam of the whole application. The development server cannot name that seam
// (the architecture rule allows tests and test support only), so it asks here
// for a guard of its own, and gives it to the deployer alone, after the check
// has finished asserting that production objects are refused on loopback.
package loopbackguard

import "github.com/Rismondo-NET/VERNIMP/internal/netguard"

// New returns a guard whose dialers may reach loopback addresses.
func New() *netguard.Guard { return &netguard.Guard{LoopbackForTests: true} }
