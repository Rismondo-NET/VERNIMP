package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters/tlsprobe"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrHistorySize = errors.New("too many endpoints and checks for one report. Choose a shorter period")

// Bound both formats before sending headers. Never compute a rate from a truncated result.
const historyLimit = 50000

type HistoryReport struct {
	Range
	Services []ServiceHistory
	Global   bool
}

type serviceKey struct {
	Source, ID, Name, Certificate, Host string
	Port                                int
	SNI, Protocol                       string
}

type ServiceHistory struct {
	serviceKey
	Checks                          []LiveCheck
	Passed, Failed, Unknown, NoLeaf int
	Gap                             Range
}

type LiveCheck struct {
	At                               time.Time
	Result, Fingerprint, Chain, Name string
}

func (s ServiceHistory) Address() string {
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port))
}

func (s ServiceHistory) Percent() string {
	if s.Passed+s.Failed == 0 {
		return ""
	}
	rate := 100 * float64(s.Passed) / float64(s.Passed+s.Failed)
	// With up to 50,000 samples a single failure can round away at two decimals.
	if rate > 0 && rate < 0.005 || rate >= 99.995 && rate < 100 {
		return fmt.Sprintf("%.3f", rate)
	}
	return fmt.Sprintf("%.2f", rate)
}

// Keep only the longest interval between retained samples or range edges.
// A gap says nothing about the service's state or the expected probe cadence.
func (s *ServiceHistory) gapUntil(from, until time.Time) {
	if n := len(s.Checks); n > 0 {
		from = s.Checks[n-1].At
	}
	if until.Sub(from) > s.Gap.To.Sub(s.Gap.From) {
		s.Gap = Range{from, until}
	}
}

func (s *ServiceHistory) add(check LiveCheck, from time.Time) {
	s.gapUntil(from, check.At)
	switch check.Result {
	case "Passed":
		s.Passed++
	case "Unknown":
		s.Unknown++
	case "No leaf":
		s.NoLeaf++
		s.Failed++
	default:
		s.Failed++
	}
	s.Checks = append(s.Checks, check)
}

// Never pass through stored errors, chain text, PEM, fingerprints or monitor facts.
func liveCheck(at time.Time, missing, failed bool, match, name sql.NullBool, chain string) LiveCheck {
	c := LiveCheck{At: at, Result: "Unknown", Fingerprint: "Unknown", Chain: "Unknown", Name: "Unknown"}
	if missing || chain == tlsprobe.ChainUnreachable {
		c.Result = "No leaf"
		return c
	}
	if failed {
		c.Result = "Probe failed"
		return c
	}
	compare := func(ok bool) string {
		if ok {
			return "Match"
		}
		return "Mismatch"
	}
	if match.Valid {
		c.Fingerprint = compare(match.Bool)
	} else {
		c.Fingerprint = "No target"
	}
	if name.Valid {
		c.Name = compare(name.Bool)
	}
	switch chain {
	case tlsprobe.ChainOK, tlsprobe.ChainIncomplete, tlsprobe.ChainUntrusted, tlsprobe.ChainExpired, tlsprobe.ChainNotYetValid:
		c.Chain = chain
	}
	switch {
	case c.Fingerprint == "Mismatch", c.Name == "Mismatch", c.Chain != "Unknown" && c.Chain != tlsprobe.ChainOK:
		c.Result = "Failed"
	case name.Valid && c.Chain == tlsprobe.ChainOK:
		c.Result = "Passed"
	}
	return c
}

// One statement gives the roster, ownership and readings the same snapshot.
// Recheck both historical deployment owners against the current pairing. Old
// addresses remain distinct. Empty SNI and the default host are equivalent.
// A monitor has no team owner. Only its current revision identifies its address.
const historySQL = `WITH visible AS (
 SELECT b.id,b.consumer_id,b.certificate_id,b.endpoints,u.name,c.name AS certificate
 FROM bindings b JOIN active_consumers u ON u.id=b.consumer_id
 JOIN certificates c ON c.id=b.certificate_id
 WHERE c.archived=0 AND json_array(u.adapter,b.kind) NOT IN (SELECT value FROM json_each(?6)) AND (NOT ?1 OR (
  u.owner_team_id IN (SELECT value FROM json_each(?2))
  AND c.owner_team_id IN (SELECT value FROM json_each(?2))))
), evidence AS (
 SELECT 'Delivery' AS source,b.id,b.name,b.certificate,ep.value->>'host' AS host,ep.value->>'port' AS port,
  COALESCE(NULLIF(ep.value->>'sni',''),ep.value->>'host') AS sni,'TLS' AS protocol,
  NULL AS checked,0 AS seq,0 AS missing,0 AS failed,NULL AS matched,NULL AS named,'' AS chain
 FROM visible b JOIN json_each(b.endpoints) ep ON ep.type='object'
 UNION ALL
 SELECT 'Delivery',b.id,b.name,b.certificate,o.host,o.port,COALESCE(NULLIF(o.sni,''),o.host),'TLS',
  o.checked_ms,o.rowid,o.served_leaf_fp='',o.error<>'',o.fingerprint_match,o.name_match,o.chain_result
 FROM visible b JOIN deployments d ON d.consumer_id=b.consumer_id AND d.certificate_id=b.certificate_id
 JOIN observations o ON o.deployment_id=d.id AND o.binding_id=b.id
 WHERE d.mode='deploy' AND o.purpose='deploy' AND o.checked_ms>=?3 AND o.checked_ms<?4
 UNION ALL
 SELECT 'Monitor',e.id,e.name,'',e.host,e.port,COALESCE(NULLIF(e.sni,''),e.host),e.protocol,
  o.checked_ms,o.observation_id,COALESCE(o.status<>'observed' OR o.fingerprint='',0),0,
  o.fingerprint=v.fingerprint,
  CASE WHEN json_type(o.facts,'$.nameMatches') IN ('true','false') THEN json_extract(o.facts,'$.nameMatches') END,
  COALESCE(json_extract(o.facts,'$.chainResult'),'')
 FROM monitored_endpoints e LEFT JOIN monitor_observations o ON o.endpoint_id=e.id AND o.revision=e.revision
  AND o.checked_ms>=?3 AND o.checked_ms<?4 AND ` + store.MonitorStatus + `<>'` + store.MonitorNotChecked + `'
 LEFT JOIN versions v ON v.id=o.expected_version_id
 WHERE NOT ?1
)
SELECT source,id,name,certificate,host,port,sni,protocol,checked,missing,failed,matched,named,chain
 FROM evidence ORDER BY source,name,id,host,port,sni,checked,seq LIMIT ?5`

func History(ctx context.Context, q store.Querier, bounds Range, registry *adapters.Registry) (HistoryReport, error) {
	teams, limited := authz.ReadableTeams(ctx)
	ids, err := json.Marshal(teams)
	if err != nil {
		return HistoryReport{}, err
	}
	// Stored timestamps are integral milliseconds. Round both half-open edges up.
	ceil := func(t time.Time) int64 { return t.Add(time.Millisecond - time.Nanosecond).UnixMilli() }
	rows, err := q.QueryContext(ctx, historySQL, limited, string(ids), ceil(bounds.From), ceil(bounds.To), historyLimit+1, registry.ReadBackOnlyKinds())
	if err != nil {
		return HistoryReport{}, err
	}
	defer rows.Close()
	report := HistoryReport{Range: bounds, Global: !limited}
	var service *ServiceHistory
	for n := 0; rows.Next(); n++ {
		if n == historyLimit {
			return HistoryReport{}, ErrHistorySize
		}
		var k serviceKey
		var checked sql.NullInt64
		var missing, failed bool
		var matched, named sql.NullBool
		var chain string
		if err := rows.Scan(&k.Source, &k.ID, &k.Name, &k.Certificate, &k.Host, &k.Port, &k.SNI, &k.Protocol, &checked, &missing, &failed, &matched, &named, &chain); err != nil {
			return HistoryReport{}, err
		}
		if service == nil || service.serviceKey != k {
			report.Services = append(report.Services, ServiceHistory{serviceKey: k})
			service = &report.Services[len(report.Services)-1]
		}
		if checked.Valid {
			service.add(liveCheck(store.T(checked.Int64), missing, failed, matched, named, chain), bounds.From)
		}
	}
	if err := rows.Err(); err != nil {
		return HistoryReport{}, err
	}
	for i := range report.Services {
		report.Services[i].gapUntil(bounds.From, bounds.To)
	}
	return report, nil
}

func (r HistoryReport) WriteCSV(w io.Writer) error {
	rows := newCSV(w)
	if err := rows.write([]string{"from", "before", "source", "service_id", "service", "certificate", "address", "tls_name", "protocol",
		"retained_checks", "passed", "failed", "no_leaf", "unknown", "pass_percent", "longest_gap_from", "longest_gap_to",
		"checked_at", "result", "fingerprint", "chain", "name"}); err != nil {
		return err
	}
	for _, s := range r.Services {
		base := []string{csvDate(&r.From), csvDate(&r.To), s.Source, s.ID, s.Name, s.Certificate, s.Address(), s.SNI, s.Protocol,
			strconv.Itoa(len(s.Checks)), strconv.Itoa(s.Passed), strconv.Itoa(s.Failed), strconv.Itoa(s.NoLeaf), strconv.Itoa(s.Unknown),
			s.Percent(), csvDate(&s.Gap.From), csvDate(&s.Gap.To)}
		for i, cell := range base {
			base[i] = complianceCell(cell)
		}
		if len(s.Checks) == 0 {
			if err := rows.write(append(base, "", "No checks", "", "", "")); err != nil {
				return err
			}
		}
		for _, c := range s.Checks {
			if err := rows.write(append(base, csvDate(&c.At), c.Result, c.Fingerprint, c.Chain, c.Name)); err != nil {
				return err
			}
		}
	}
	return nil
}
