package store

import (
	"context"
	"encoding/json"
)

// DNSTestCleanup identifies only the public test TXT, never the credential.
type DNSTestCleanup struct {
	Record string `json:"record"`
	Value  string `json:"value"`
	Marker string `json:"marker,omitempty"`
}

// DNSProfileTestHold returns the first unresolved cleanup and whether any
// test is unfinished. Read through the caller's write transaction when
// acknowledging a result or changing the profile.
func DNSProfileTestHold(ctx context.Context, q Querier, id string) (*DNSTestCleanup, bool, error) {
	rows, err := q.QueryContext(ctx, `SELECT seq,action,outcome,detail FROM audit_log
		WHERE object_type='dns_profile' AND object_id=? AND action IN ('dns_profile.test.started','dns_profile.test.finished')
		ORDER BY seq`, id)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	started := map[string]DNSTestCleanup{}
	var pending, legacy []DNSTestCleanup
	var legacyOpen int
	var legacyFailed bool
	var after int64
	for rows.Next() {
		var seq int64
		var action, outcome, raw string
		if err := rows.Scan(&seq, &action, &outcome, &raw); err != nil {
			return nil, false, err
		}
		var detail struct {
			DNSTestCleanup
			Pending *bool `json:"cleanupPending"`
		}
		if err := json.Unmarshal([]byte(raw), &detail); err != nil {
			return nil, false, err
		}
		if action == "dns_profile.test.started" && (detail.Record == "" || detail.Value == "") {
			return nil, true, nil
		}
		switch {
		case detail.Pending == nil:
			// Earlier versions didn't correlate a finish with a value, or
			// distinguish cleanup failures. If overlapping legacy tests had
			// any failure, check every possible test value in that group.
			if action == "dns_profile.test.started" {
				legacy = append(legacy, detail.DNSTestCleanup)
				legacyOpen++
				continue
			}
			if legacyOpen == 0 {
				return nil, true, nil
			}
			legacyFailed = legacyFailed || outcome != "ok"
			legacyOpen--
			if legacyOpen == 0 {
				if legacyFailed {
					pending = append(pending, legacy...)
				}
				legacy, legacyFailed = nil, false
			}
		case action == "dns_profile.test.started":
			if _, duplicate := started[detail.Value]; duplicate || !*detail.Pending {
				return nil, true, nil
			}
			started[detail.Value] = detail.DNSTestCleanup
		default:
			test, exists := started[detail.Value]
			if !exists {
				return nil, true, nil
			}
			delete(started, detail.Value)
			if *detail.Pending {
				pending = append(pending, test)
			}
		}
		if after == 0 && len(pending) > 0 {
			after = seq
		}
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	unfinished := len(started) != 0 || legacyOpen != 0
	// Most profiles only need the indexed test events. Reviews happen in
	// order, so advance the cursor and read each audit range at most once.
	for _, test := range pending {
		err := q.QueryRowContext(ctx, `SELECT COALESCE(min(seq),0) FROM audit_log WHERE seq>? AND object_type='dns_profile' AND object_id=?
			AND action='dns_profile.test.cleanup_acknowledged' AND outcome='ok'
			AND json_extract(detail,'$.record')=? AND json_extract(detail,'$.value')=?
			AND COALESCE(json_extract(detail,'$.marker'),'')=?`,
			after, id, test.Record, test.Value, test.Marker).Scan(&after)
		if err != nil {
			return nil, false, err
		}
		if after == 0 {
			return &test, unfinished, nil
		}
	}
	return nil, unfinished, nil
}
