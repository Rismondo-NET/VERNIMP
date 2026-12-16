package reports

// ComplianceSummary counts evidence rows, including placeholders for missing
// bindings and plans. These counts must never be treated as certificate totals.
type ComplianceSummary struct {
	Latest, Outdated, Other, Unknown int
}

func (r ComplianceReport) Summary() ComplianceSummary {
	var totals ComplianceSummary
	for _, row := range r.Rows {
		switch row.Served {
		case "Latest":
			totals.Latest++
		case "Outdated":
			totals.Outdated++
		case "Other":
			totals.Other++
		default:
			totals.Unknown++
		}
	}
	return totals
}

// HistorySummary keeps missing services separate from unclassified checks.
// Each service retains its own pass rate and gap, regardless of sample count.
type HistorySummary struct {
	Retained, Passed, Failed, Unknown, WithoutChecks int
}

func (r HistoryReport) Summary() HistorySummary {
	var totals HistorySummary
	for _, service := range r.Services {
		if len(service.Checks) == 0 {
			totals.WithoutChecks++
		}
		totals.Retained += len(service.Checks)
		totals.Passed += service.Passed
		totals.Failed += service.Failed
		totals.Unknown += service.Unknown
	}
	return totals
}
