package store

import "github.com/Rismondo-NET/VERNIMP/internal/cause"

// MonitorNotChecked is the status of a check that VERNIMP refused to make. The
// system was not asked, so it is neither unreachable nor observed.
const MonitorNotChecked = "not_checked"

// MonitorStatus is the SQL for the status of a row of monitor_observations.
const MonitorStatus = `CASE WHEN cause_code IN ('` + cause.MonitorAddressRefused + `','` + cause.DiscoveryScanRefused + `') THEN '` + MonitorNotChecked + `' ELSE status END`
