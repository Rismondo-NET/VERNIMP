package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/deploy"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ComplianceReport contains only operator-facing fields. One row represents one
// expected endpoint, or the visible binding or certificate when none exists.
type ComplianceReport struct {
	At           time.Time
	Certificates int // of servers and services
	Rows         []ComplianceRow
}

// WithoutDevices is for a page that a person reads. No system of VERNIMP has
// the certificate of a device, so its row has nothing that proves anything.
func (r ComplianceReport) WithoutDevices() ComplianceReport {
	r.Rows = slices.DeleteFunc(slices.Clone(r.Rows), func(v ComplianceRow) bool { return v.Category == store.Devices })
	return r
}

type ComplianceRow struct {
	ID, Name, Environment, State, Renewal, Source string
	Expiry, RenewalStart                          *time.Time
	Consumer, Binding, Endpoint                   string
	Configured, Served, Chain, Evidence           string
	ReadAt, CheckedAt, ServedExpiry               *time.Time
	Category                                      store.Category
	Origin                                        string
}

func Compliance(ctx context.Context, q store.Querier, now time.Time, plan RenewalPlanner, registry *adapters.Registry) (ComplianceReport, error) {
	entries, err := inventoryEntries(ctx, q, now, plan, nil)
	if err != nil {
		return ComplianceReport{}, err
	}
	teams, limited := authz.ReadableTeams(ctx)
	ids, err := json.Marshal(teams)
	if err != nil {
		return ComplianceReport{}, err
	}
	report := ComplianceReport{At: now.UTC()}
	readBack := registry.ReadBackOnlyKinds()
	for _, e := range entries {
		if e.data.Category == store.Services {
			report.Certificates++
		}
		if err := report.addCertificate(ctx, q, e, limited, string(ids), readBack); err != nil {
			return ComplianceReport{}, err
		}
	}
	return report, nil
}

// Start from the certificate so hidden consumers are indistinguishable from
// absent bindings. Recheck ownership and the version selected during planning.
// A delivery's requested version is never evidence of what was actually used.
func (r *ComplianceReport) addCertificate(ctx context.Context, q store.Querier, e inventoryEntry, limited bool, teams, readBack string) error {
	rows, err := q.QueryContext(ctx, `SELECT COALESCE(b.id,''), COALESCE(u.name,''), COALESCE(ep.key+1,''),
		COALESCE(p.state,''), COALESCE(d.state,''), COALESCE(p.superseded_by<>'' OR d.superseded_by<>'',0),
		p.configured_read_ms, COALESCE(p.configured_fp,''),
		(SELECT id FROM versions WHERE certificate_id=c.id AND fingerprint=p.configured_fp ORDER BY created_ms DESC,rowid DESC LIMIT 1),
		o.checked_ms, COALESCE(o.purpose,''), COALESCE(o.error<>'',0), COALESCE(o.served_leaf_fp,''),
		(SELECT id FROM versions WHERE certificate_id=c.id AND fingerprint=o.served_leaf_fp ORDER BY created_ms DESC,rowid DESC LIMIT 1),
		COALESCE(o.chain_result,''),o.served_not_after_ms
	FROM certificates c
	LEFT JOIN bindings b ON b.certificate_id=c.id AND (NOT ? OR b.consumer_id IN
		(SELECT id FROM consumers WHERE owner_team_id IN (SELECT value FROM json_each(?))))
	LEFT JOIN consumers u ON u.id=b.consumer_id
	LEFT JOIN deployment_bindings p ON p.rowid=(`+store.LatestBindingPlanSQL+`)
	LEFT JOIN deployments d ON d.id=p.deployment_id
	LEFT JOIN json_each(CASE WHEN json_array(u.adapter,b.kind) NOT IN (SELECT value FROM json_each(?)) AND json_type(p.endpoints)='array' THEN p.endpoints ELSE '[]' END) ep
	LEFT JOIN observations o ON o.rowid=(`+store.LatestEndpointObservationSQL+`)
	WHERE c.id=? AND c.archived=0 AND (NOT ? OR c.owner_team_id IN (SELECT value FROM json_each(?)))
		AND COALESCE((SELECT id FROM versions WHERE certificate_id=c.id ORDER BY created_ms DESC,rowid DESC LIMIT 1),'')=?
	ORDER BY u.name,b.id,ep.key`, limited, teams, deploy.ModeImport, readBack, e.data.ID, limited, teams, e.version.ID)
	if err != nil {
		return err
	}
	defer rows.Close()
	c := e.data
	base := ComplianceRow{ID: c.ID, Name: c.Name, Environment: c.Environment, State: c.State,
		Expiry: c.NotAfter, RenewalStart: c.RenewalStart, Source: c.RenewalSource,
		Configured: "Unknown", Served: "Unknown", Chain: "Unknown", Category: c.Category, Origin: c.origin()}
	switch {
	case c.Source != "":
		base.Renewal = "Client managed"
	case e.cert.Paused:
		base.Renewal = "Paused"
	case c.NotAfter == nil:
		base.Renewal = "Awaiting issue"
	case c.State == StateRevoked:
		base.Renewal = "Revoked"
	case c.RenewalSource == "held":
		base.Renewal = "On hold"
	case c.RenewalStart == nil:
		base.Renewal = "No date"
	case !r.At.Before(*c.RenewalStart):
		base.Renewal = "Due"
	default:
		base.Renewal = "Scheduled"
	}
	before := len(r.Rows)
	for rows.Next() {
		row := base
		var place, delivery, configured, purpose, served, chain string
		var read, checked, expiry sql.NullInt64
		var configuredID, servedID sql.NullString
		var superseded, failed bool
		if err := rows.Scan(&row.Binding, &row.Consumer, &row.Endpoint, &place, &delivery, &superseded,
			&read, &configured, &configuredID, &checked, &purpose, &failed, &served, &servedID, &chain, &expiry); err != nil {
			return err
		}
		switch {
		case row.Binding == "":
			row.Evidence = "No visible binding"
		case place == "":
			row.Evidence = "No delivery plan"
		case superseded || delivery == deploy.StateSuperseded:
			row.Evidence = "Superseded"
		case delivery == deploy.StateRollingBack || delivery == deploy.StateRolledBack || place == store.BindRestored || place == store.BindRestoring || purpose == "rollback":
			row.Evidence = "Review rollback"
		default:
			row.ReadAt = reportTime(read)
			if read.Valid {
				row.Configured = versionStatus(configured, configuredID, e.version.ID)
				if configured == "" {
					row.Configured = "None selected"
				}
			}
			row.CheckedAt = reportTime(checked)
			switch {
			case row.Endpoint == "":
				row.Evidence = "No probe configured"
			case !checked.Valid || purpose != "deploy":
				row.Evidence = "No probe result"
			case read.Valid && checked.Int64 < read.Int64:
				row.Evidence = "Before read-back"
			case failed || served == "" || chain == tlsprobe.ChainUnreachable:
				row.Evidence = "Probe failed"
			default:
				row.Evidence = "Observed"
				row.Served = versionStatus(served, servedID, e.version.ID)
				row.ServedExpiry = reportTime(expiry)
				switch chain {
				case tlsprobe.ChainOK, tlsprobe.ChainIncomplete, tlsprobe.ChainUntrusted, tlsprobe.ChainExpired, tlsprobe.ChainNotYetValid:
					row.Chain = chain
				}
			}
		}
		r.Rows = append(r.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if before == len(r.Rows) {
		return errors.New("certificate changed during report generation")
	}
	return nil
}

func reportTime(ms sql.NullInt64) *time.Time {
	if !ms.Valid {
		return nil
	}
	t := store.FromNullMs(ms).UTC()
	return &t
}

func versionStatus(fingerprint string, matched sql.NullString, current string) string {
	switch {
	case fingerprint == "" || current == "":
		return "Unknown"
	case !matched.Valid:
		return "Other"
	case matched.String == current:
		return "Latest"
	default:
		return "Outdated"
	}
}

// Importers may discard leading spaces or invisible characters, or normalize
// full-width operators. Preserve the original value after the apostrophe.
func complianceCell(cell string) string {
	trimmed := strings.TrimLeftFunc(cell, func(c rune) bool {
		return unicode.IsSpace(c) || unicode.IsControl(c) || unicode.Is(unicode.Cf, c)
	})
	_, formula := spreadsheetCell(trimmed)
	if formula || strings.IndexAny(trimmed, "＝＋－＠") == 0 || strings.IndexAny(cell, "\n\r\t") == 0 {
		return "'" + cell
	}
	return cell
}

func (r ComplianceReport) WriteCSV(w io.Writer) error {
	rows := newCSV(w)
	if err := rows.write([]string{"as_of", "certificate_id", "certificate", "environment", "not_after", "state", "renewal", "renewal_source", "renewal_start",
		"consumer", "binding_id", "endpoint_number", "configured_version", "read_at", "served_version", "served_not_after", "chain", "evidence", "checked_at", "category", "origin"}); err != nil {
		return err
	}
	for _, v := range r.Rows {
		row := []string{csvDate(&r.At), v.ID, v.Name, v.Environment, csvDate(v.Expiry), v.State, v.Renewal, v.Source, csvDate(v.RenewalStart),
			v.Consumer, v.Binding, v.Endpoint, v.Configured, csvDate(v.ReadAt), v.Served, csvDate(v.ServedExpiry), v.Chain, v.Evidence, csvDate(v.CheckedAt), string(v.Category), v.Origin}
		for i, cell := range row {
			row[i] = complianceCell(cell)
		}
		if err := rows.write(row); err != nil {
			return err
		}
	}
	return nil
}
