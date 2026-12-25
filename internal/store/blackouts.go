package store

import (
	"cmp"
	"context"
	"encoding/json"
	"slices"
	"time"
)

// Blackout is a period in which VERNIMP starts no delivery by itself.
type Blackout struct {
	ID, Name, Reason string
	Starts, Ends     time.Time
	TimeZone         string // for showing and editing; the two times are instants
	AllSystems       bool
	Revision         int64
	// ConsumerIDs names the chosen consumers that still exist, none with AllSystems.
	ConsumerIDs []string
}

// addBlackouts attaches their periods to these consumers, ended ones included.
// Whether one counts depends on the time that is asked about.
func addBlackouts(ctx context.Context, q Querier, consumers []Consumer) error {
	all, err := ListBlackouts(ctx, q)
	at := make(map[string]*Consumer, len(consumers))
	for i := range consumers {
		at[consumers[i].ID] = &consumers[i]
	}
	for i := range all {
		p := &all[i]
		for j := range consumers {
			if p.AllSystems {
				consumers[j].Blackouts = append(consumers[j].Blackouts, p)
			}
		}
		for _, id := range p.ConsumerIDs {
			if c := at[id]; c != nil {
				c.Blackouts = append(c.Blackouts, p)
			}
		}
	}
	return err
}

// SortBlackouts puts the earliest first.
func SortBlackouts(all []*Blackout) {
	slices.SortFunc(all, func(a, b *Blackout) int {
		return cmp.Or(a.Starts.Compare(b.Starts), a.Ends.Compare(b.Ends))
	})
}

// BlackoutAt is the period that keeps a change from starting at this time: one
// that runs, or one that begins before the change would have to be over. With
// several, the one that ends last.
func (c Consumer) BlackoutAt(at time.Time, change time.Duration) *Blackout {
	var found *Blackout
	for _, p := range c.Blackouts {
		if p.Starts.Before(at.Add(change)) && at.Before(p.Ends) && (found == nil || p.Ends.After(found.Ends)) {
			found = p
		}
	}
	return found
}

// ListBlackouts lists every period, ended ones included, by start.
func ListBlackouts(ctx context.Context, q Querier) ([]Blackout, error) {
	rows, err := q.QueryContext(ctx, `SELECT blackout_id,name,reason,starts_ms,ends_ms,time_zone,all_systems,revision,
		(SELECT json_group_array(x.consumer_id) FROM delivery_blackout_consumers x JOIN active_consumers c ON c.id=x.consumer_id WHERE x.blackout_id=p.blackout_id)
		FROM delivery_blackouts p ORDER BY starts_ms,ends_ms,blackout_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Blackout
	for rows.Next() {
		var p Blackout
		var starts, ends int64
		var consumers string
		if err := rows.Scan(&p.ID, &p.Name, &p.Reason, &starts, &ends, &p.TimeZone, &p.AllSystems, &p.Revision, &consumers); err != nil {
			return nil, err
		}
		p.Starts, p.Ends = T(starts), T(ends)
		if err := json.Unmarshal([]byte(consumers), &p.ConsumerIDs); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// GetBlackout reads one period.
func GetBlackout(ctx context.Context, q Querier, id string) (Blackout, error) {
	all, err := ListBlackouts(ctx, q)
	if err != nil {
		return Blackout{}, err
	}
	if i := slices.IndexFunc(all, func(p Blackout) bool { return p.ID == id }); i >= 0 {
		return all[i], nil
	}
	return Blackout{}, ErrNotFound
}

// SaveBlackout writes a period with the consumers it is for.
func SaveBlackout(ctx context.Context, q Querier, p Blackout) error {
	_, err := q.ExecContext(ctx, `INSERT INTO delivery_blackouts(blackout_id,name,reason,starts_ms,ends_ms,time_zone,all_systems,revision) VALUES(?,?,?,?,?,?,?,?)
		ON CONFLICT(blackout_id) DO UPDATE SET name=excluded.name,reason=excluded.reason,starts_ms=excluded.starts_ms,ends_ms=excluded.ends_ms,
			time_zone=excluded.time_zone,all_systems=excluded.all_systems,revision=excluded.revision`,
		p.ID, p.Name, p.Reason, Ms(p.Starts), Ms(p.Ends), p.TimeZone, b2i(p.AllSystems), p.Revision)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, `DELETE FROM delivery_blackout_consumers WHERE blackout_id=?`, p.ID); err != nil {
		return err
	}
	_, err = q.ExecContext(ctx, `INSERT INTO delivery_blackout_consumers(blackout_id,consumer_id) SELECT ?,value FROM json_each(?)`, p.ID, jsonString(append([]string{}, p.ConsumerIDs...)))
	return err
}

// DeleteBlackout removes a period.
func DeleteBlackout(ctx context.Context, q Querier, id string) error {
	_, err := q.ExecContext(ctx, `DELETE FROM delivery_blackouts WHERE blackout_id=?`, id)
	return err
}
