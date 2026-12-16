// Command scep-profile checks a synthetic profile locally. It never starts a lab.
package main

import (
	"encoding/json/v2"
	"fmt"
	"io"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/scep"
)

const maxProfile = 8 << 10

func main() {
	os.Exit(check(os.Args[1:], os.Stdin, os.Stdout))
}

func check(args []string, in io.Reader, out io.Writer) int {
	if len(args) != 1 {
		fmt.Fprintln(out, "Usage: scep-profile expected-machine.test < synthetic-profile.json")
		return 2
	}
	raw, err := io.ReadAll(io.LimitReader(in, maxProfile+1))
	var profile *scep.DeviceProfile
	if err != nil || len(raw) > maxProfile || json.Unmarshal(raw, &profile, json.RejectUnknownMembers(true)) != nil || profile == nil {
		fmt.Fprintln(out, "Invalid profile. Supply one JSON object up to 8 KiB with unique, documented fields and no credentials.")
		return 2
	}
	if reasons := profile.Blockers(args[0]); len(reasons) != 0 {
		fmt.Fprintln(out, "Ineligible for the isolated SCEP lab.")
		for _, reason := range reasons {
			fmt.Fprintln(out, "-", reason)
		}
		return 1
	}
	fmt.Fprintln(out, "Eligible for the isolated SCEP lab only. Exact machine CN and DNS SAN, device RSA-3072, TLS client authentication and pinned request. No approval or issuance.")
	return 0
}
