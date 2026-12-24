package serversettings

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/lifecycle"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	// TrialTime is how long a change of the console address waits for a
	// confirmation. It starts when the server answers at the new address.
	TrialTime = 5 * time.Minute
	// watchEvery is how often the server looks for an order of `vernimpd
	// settings reset` and at the end of a trial.
	watchEvery = 2 * time.Second

	object   = "server_settings"
	systemID = "system"
	// ConditionNotApplied is the alert about saved settings that do not apply.
	ConditionNotApplied = "server_settings_not_applied"
)

// Checked is a change that the server could start with.
type Checked struct {
	// Values are the proposed values in their stored form.
	Values Values
	// Effects are sentences about what else the change does.
	Effects []string
}

// Service serves the settings of one running server.
type Service struct {
	DB    *store.DB
	Audit *audit.Writer
	Clock clock.Clock

	// Start are the values of the configuration file and Running those this
	// process uses, both in the stored form of Normal.
	Start, Running Values
	// Plan is what was decided at the start of this process.
	Plan Plan
	// PublicURL is the address in use. It can come from the older console
	// setting that only chose among the allowed names.
	PublicURL string

	// Unavailable are settings without an effect in this kind of installation,
	// with the reason.
	Unavailable map[string]string

	// Normal brings one value into its stored form, or refuses its type.
	Normal func(key string, value json.RawMessage) (json.RawMessage, error)
	// Check refuses values the server could not start with. changed are the
	// proposed values, next is what would apply together with them.
	Check func(ctx context.Context, changed []string, next Values) ([]string, error)
	// Show fills in what an empty value means, for example the built-in list.
	Show func(key string, value json.RawMessage) json.RawMessage
	// Reload starts the server again as soon as no job is in a step.
	Reload func()
	// Working is the number of jobs in a step, and Reloading says that a start
	// is waiting for them.
	Working   func() int
	Reloading func() bool
	// Addresses finds the private addresses of this server. Nil: none.
	Addresses func() []string
	// Orders reads the orders of the reset command. Nil: none.
	Orders func() []Order
	// OrderDone removes one order after it was carried out.
	OrderDone func(Order)

	mu    sync.Mutex
	trial bool // this process serves unconfirmed values
	// ends is when the time of that trial is over, by Clock.Elapsed: a
	// corrected time of day makes it neither longer nor shorter.
	ends atomic.Pointer[time.Duration]
}

// Order is a reset that the server administrator asked for on the server.
type Order struct {
	Key, Actor string
	// ID names this order among several.
	ID string
}

// FieldError names the setting a refusal is about.
type FieldError struct{ Key, Message string }

func (e *FieldError) Error() string { return e.Message }
func (e *FieldError) Unwrap() error { return lifecycle.ErrInvalid }

// Refuse is the refusal of one setting. The message can repeat the value.
func Refuse(key, format string, args ...any) error {
	return &FieldError{key, Hidden(fmt.Sprintf(format, args...))}
}

func conflict(format string, args ...any) error {
	return fmt.Errorf("%w: %s", lifecycle.ErrConflict, fmt.Sprintf(format, args...))
}

// Setting is one setting as the console shows it.
type Setting struct {
	Key   string          `json:"key"`
	Group string          `json:"group"`
	Value json.RawMessage `json:"value"`
	Start json.RawMessage `json:"startValue"`
	// Source is where Value comes from: file, console or trial.
	Source  string `json:"source"`
	SavedBy string `json:"savedBy,omitempty"`
	SavedAt string `json:"savedAt,omitempty"`
	// Held is why a saved value does not apply, and SavedValue is that value.
	Held       string          `json:"notApplied,omitempty"`
	SavedValue json.RawMessage `json:"savedValue,omitempty"`
	// Restored: SavedValue came with a backup and waits for a decision.
	Restored bool `json:"restored,omitempty"`
	// Pending is the value after the restart that is due.
	Pending json.RawMessage `json:"pendingValue,omitempty"`
	// Confirm: a person confirms every change. The review says it for a change
	// that is confirmed only because it allows more.
	Confirm bool   `json:"confirm"`
	Trial   bool   `json:"trial"`
	Fixed   string `json:"fixed,omitempty"`
	Page    string `json:"page,omitempty"`
}

// TrialView is a change that waits for its confirmation.
type TrialView struct {
	// Revision names this change. An answer to it carries it.
	Revision int64    `json:"revision"`
	Keys     []string `json:"keys"`
	By       string   `json:"startedBy"`
	// Ends is empty until the server answers with the new values.
	Ends string `json:"endsAt,omitempty"`
	// Address is where the confirmation has to be given, if it is known.
	Address string `json:"address,omitempty"`
}

// RevertedView tells why the last trial went back.
type RevertedView struct {
	Reason string   `json:"reason"`
	Keys   []string `json:"keys"`
	At     string   `json:"at"`
}

// View is the whole page.
type View struct {
	Revision int64         `json:"revision"`
	Settings []Setting     `json:"settings"`
	Trial    *TrialView    `json:"trial,omitempty"`
	Reverted *RevertedView `json:"reverted,omitempty"`
	// Restarting: a change is saved and the server starts again as soon as the
	// Working jobs have finished their step.
	Restarting bool `json:"restarting"`
	// Addresses are the private addresses of this server, offered for a listener.
	Addresses []string `json:"serverAddresses"`
	Working   int      `json:"workingJobs"`
}

func stamp(ms int64) string {
	if ms == 0 {
		return ""
	}
	return store.T(ms).UTC().Format(time.RFC3339)
}

// decide is Decide with what this process found out at its start: a value it
// could not use stays held until it is saved again.
func (s *Service) decide(row store.ServerSettings) Plan {
	row = s.measured(row)
	if t := row.Trial; t != nil && t.State == store.TrialStarting && s.Plan.Trial {
		mine := *t // this process is the start that tries it
		mine.State = store.TrialSaved
		row.Trial = &mine
	}
	plan := Decide(s.Start, row, s.Unavailable, s.Clock.Now())
	for key, reason := range s.Plan.Held {
		if _, off := s.Plan.Values[key]; !off && (reason == HeldRestored || reason == HeldStartChanged) {
			continue // Decide finds these itself, until somebody saves the value again
		}
		saved, applies := plan.Values[key]
		switch {
		case applies && !bytes.Equal(saved, s.Running[key]):
			plan = plan.Hold(key, reason)
		case applies:
			continue
		}
		if value, off := s.Plan.Values[key]; off {
			// The start value of the file is left out as well.
			plan = plan.TurnOff(key, reason)
			plan.Values[key] = value
		}
	}
	return plan
}

// measured replaces the end of a running trial by the one this process
// measures, if the time of day was corrected since.
func (s *Service) measured(row store.ServerSettings) store.ServerSettings {
	ends := s.ends.Load()
	if ends == nil || row.Trial == nil || row.Trial.State != store.TrialServing {
		return row
	}
	at := s.Clock.Now().Add(*ends - s.Clock.Elapsed())
	if off := at.Sub(store.T(row.Trial.DeadlineMs)); off > -time.Second && off < time.Second && *ends > s.Clock.Elapsed() {
		return row
	}
	mine := *row.Trial
	mine.DeadlineMs = store.Ms(at)
	row.Trial = &mine
	return row
}

// View reads the settings with their origin.
func (s *Service) View(ctx context.Context) (View, error) {
	view, err := s.view(ctx)
	return Hidden(view), err
}

func (s *Service) view(ctx context.Context) (View, error) {
	row, err := store.GetServerSettings(ctx, s.DB.SQL())
	if err != nil {
		return View{}, err
	}
	row = s.measured(row)
	names := map[string]string{}
	name := func(id string) (string, error) {
		if known, ok := names[id]; ok || id == "" {
			return known, nil
		}
		names[id] = id
		u, err := store.GetUser(ctx, s.DB.SQL(), id)
		if errors.Is(err, store.ErrNotFound) {
			return id, nil // deleted, or the server administrator
		}
		if err == nil {
			names[id] = u.Username
		}
		return names[id], err
	}
	restarting := s.Reloading != nil && s.Reloading()
	out := View{Revision: row.Revision, Restarting: restarting}
	if s.Working != nil {
		out.Working = s.Working()
	}
	plan := s.decide(row)
	next := s.with(plan.Values)
	for _, d := range Definitions {
		if reason := s.Unavailable[d.Key]; reason != "" {
			d.Fixed = reason
		}
		v := Setting{Key: d.Key, Group: d.Group, Value: s.shown(d.Key, s.Running), Start: s.shown(d.Key, s.Start),
			Source: "file", Confirm: d.Confirm, Trial: d.Trial, Fixed: d.Fixed, Page: d.Page}
		if d.Key == "public_url" && s.PublicURL != "" {
			v.Value = mustJSON(s.PublicURL)
			if !bytes.Equal(v.Value, v.Start) {
				v.Source = "console"
			}
		}
		saved, ok := row.Saved[d.Key]
		if ok && d.Editable() {
			if v.SavedBy, err = name(saved.By); err != nil {
				return View{}, err
			}
			v.SavedAt = stamp(saved.AtMs)
			if reason := plan.Held[d.Key]; reason != "" {
				v.Held, v.SavedValue = reason, s.show(d.Key, saved.Value)
				v.Restored = waits(d.Key, saved, s.Start, s.Unavailable)
			} else if !bytes.Equal(saved.Value, s.Start[d.Key]) {
				v.Source = "console"
			}
		} else if d.Editable() {
			v.Held = plan.Held[d.Key] // the start value cannot be used either
		}
		if plan.Trial {
			if _, tried := row.Trial.Values[d.Key]; tried {
				v.Source = "trial"
			}
		}
		if after := next[d.Key]; restarting && d.Editable() && !bytes.Equal(after, s.Running[d.Key]) {
			v.Pending = s.show(d.Key, after)
		}
		out.Settings = append(out.Settings, v)
	}
	out.Addresses = []string{}
	if s.Addresses != nil {
		out.Addresses = s.Addresses()
	}
	if plan.Trial {
		t := &TrialView{Revision: row.Trial.Revision, Keys: slices.Sorted(maps.Keys(row.Trial.Values)), Address: s.trialAddress(plan.Values)}
		if t.By, err = name(row.Trial.By); err != nil {
			return View{}, err
		}
		if row.Trial.State == store.TrialServing {
			t.Ends = stamp(row.Trial.DeadlineMs)
		}
		out.Trial = t
	}
	if row.Reverted != nil {
		out.Reverted = &RevertedView{Reason: row.Reverted.Reason, Keys: row.Reverted.Keys, At: stamp(row.Reverted.AtMs)}
	}
	return out, nil
}

func (s *Service) shown(key string, from Values) json.RawMessage { return s.show(key, from[key]) }

func (s *Service) show(key string, value json.RawMessage) json.RawMessage {
	if s.Show != nil {
		value = s.Show(key, value)
	}
	return value
}

func mustJSON(v any) json.RawMessage {
	raw, _ := json.Marshal(v) // strings and lists of strings only
	return raw
}

func text(values Values, key string) string {
	var out string
	_ = json.Unmarshal(values[key], &out)
	return out
}

// trialAddress is where the administrator opens the console during a trial.
func (s *Service) trialAddress(values Values) string {
	next := s.with(values)
	if public := text(next, "public_url"); public != "" {
		return public
	}
	var hosts []string
	_ = json.Unmarshal(next["allowed_hosts"], &hosts)
	_, port, err := net.SplitHostPort(text(next, "listen"))
	if err != nil || len(hosts) == 0 {
		return ""
	}
	return (&url.URL{Scheme: "https", Host: strings.TrimSuffix(net.JoinHostPort(hosts[0], port), ":443")}).String()
}

func (s *Service) with(values Values) Values {
	next := maps.Clone(s.Start)
	maps.Copy(next, values)
	return next
}

// Change is one save of the console. A null value goes back to the start value.
type Change struct {
	Revision int64  `json:"revision"`
	Values   Values `json:"values"`
}

// Line is one changed setting of a review.
type Line struct {
	Key  string          `json:"key"`
	From json.RawMessage `json:"from"`
	To   json.RawMessage `json:"to"`
	// Start: To is the start value of the configuration file.
	Start bool `json:"startValue,omitempty"`
}

// Review is what a change would do. It changes nothing.
type Review struct {
	Revision int64    `json:"revision"`
	Lines    []Line   `json:"changes"`
	Effects  []string `json:"effects"`
	Confirm  bool     `json:"confirm"`
	// Fresh: an earlier confirmation does not count for it.
	Fresh   bool   `json:"fresh"`
	Trial   bool   `json:"trial"`
	Address string `json:"address,omitempty"`
	Working int    `json:"workingJobs"`
}

type prepared struct {
	Review
	row    store.ServerSettings
	values Values // stored form, without the lines that change nothing; nil resets
	next   Values
	// tried are the settings that go back unless somebody confirms them.
	tried map[string]bool
	// used and discarded are the values of a backup, if this change is the
	// decision about them.
	used, discarded Values
}

func (s *Service) prepare(ctx context.Context, q store.Querier, in Change) (prepared, error) {
	var p prepared
	if len(in.Values) == 0 {
		return p, fmt.Errorf("%w: name at least one setting", lifecycle.ErrInvalid)
	}
	row, err := store.GetServerSettings(ctx, q)
	if err != nil {
		return p, err
	}
	if row.Revision != in.Revision {
		return p, conflict("the server settings changed after you opened them. Reload the page and try again")
	}
	if row.Trial != nil {
		return p, conflict("confirm or take back the change of the console address first")
	}
	plan := s.decide(row)
	current := s.with(plan.Values)
	if _, saved := plan.Values["public_url"]; !saved {
		current["public_url"] = mustJSON(s.PublicURL)
	}
	p.row, p.values, p.next, p.tried, p.used, p.discarded = row, Values{}, maps.Clone(current), map[string]bool{}, Values{}, Values{}
	// After a restore one decision covers everything that waits: what is used
	// and what is discarded.
	var undecided []string
	for key, saved := range row.Saved {
		if waits(key, saved, s.Start, s.Unavailable) {
			undecided = append(undecided, key)
		}
	}
	decides := slices.ContainsFunc(undecided, func(key string) bool { _, named := in.Values[key]; return named })
	if decides {
		for key := range in.Values {
			decides = decides && slices.Contains(undecided, key)
		}
		if !decides || len(in.Values) != len(undecided) {
			return p, conflict("first decide about all settings from the backup together, under Settings, Server settings")
		}
	}
	groups := map[bool]bool{}
	for _, key := range slices.Sorted(maps.Keys(in.Values)) {
		d, ok := Find(key)
		if !ok || !d.Editable() {
			return p, Refuse(key, "This setting cannot be changed in the console.")
		}
		if reason := s.Unavailable[key]; reason != "" {
			return p, Refuse(key, "%s", reason)
		}
		raw := in.Values[key]
		reset := len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null"))
		value := s.Start[key]
		if !reset {
			if err := refuseCredentials(key, raw); err != nil {
				return p, err
			}
			if value, err = s.Normal(key, raw); err != nil {
				return p, err
			}
		}
		_, held := plan.Held[key]
		_, saved := row.Saved[key]
		if bytes.Equal(value, current[key]) && (!held || reset && !saved) && (!reset || !saved) {
			continue
		}
		// What is discarded after a restore was not in use, so there is nothing
		// to try.
		tried := d.Trial && !(decides && bytes.Equal(value, current[key]))
		groups[tried], p.tried[key] = true, tried
		if saved := row.Saved[key].Value; decides && bytes.Equal(value, saved) {
			p.used[key] = saved
		} else if decides {
			p.discarded[key] = saved
		}
		p.next[key] = value
		if reset {
			p.values[key] = nil
		} else {
			p.values[key] = value
		}
		more := Grants(key, current[key], value)
		p.Confirm = p.Confirm || d.Confirm || more
		p.Fresh = p.Fresh || more && d.Asks != ""
		p.Lines = append(p.Lines, Line{Key: key, From: s.show(key, current[key]), To: s.show(key, value), Start: reset})
	}
	if len(p.values) == 0 {
		return p, fmt.Errorf("%w: nothing is changed", lifecycle.ErrInvalid)
	}
	if len(groups) > 1 && !decides {
		return p, fmt.Errorf("%w: change the console address separately from the other settings", lifecycle.ErrInvalid)
	}
	if p.Trial = groups[true]; p.Trial {
		// An address chosen with the older console setting is not in the file.
		// It must not change silently together with the port or the names.
		// One that is left out only because of the names stays as it is.
		_, named := p.values["public_url"]
		if _, held := plan.Held["public_url"]; !named && !held && !bytes.Equal(current["public_url"], s.Start["public_url"]) {
			p.values["public_url"], p.tried["public_url"] = current["public_url"], true
		}
	}
	changed := slices.Sorted(maps.Keys(p.values))
	if p.Effects, err = s.Check(ctx, changed, p.next); err != nil {
		return p, err
	}
	if p.Effects == nil {
		p.Effects = []string{}
	}
	p.Revision = row.Revision
	if p.Trial {
		p.Address = s.trialAddress(p.next)
	}
	if s.Working != nil {
		p.Working = s.Working()
	}
	return p, nil
}

// Rule is the action whose confirmation rule applies to the change.
func (r Review) Rule() string {
	if r.Fresh {
		return approval.ServerSettingsAccess
	}
	return approval.ServerSettingsChange
}

// Review says what a change would do.
func (s *Service) Review(ctx context.Context, in Change) (Review, error) {
	p, err := s.prepare(ctx, s.DB.SQL(), in)
	return Hidden(p.Review), err
}

// Transaction runs a change in a transaction of the installation's database
// that has checked the administrator again.
type Transaction func(context.Context, func(tx *sql.Tx, actor string) error) error

// Save stores a change and starts the server again with it. A change of the
// console address is only tried.
func (s *Service) Save(ctx context.Context, in Change, admin Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	// The check can open sockets, so it runs before the transaction. The
	// revision proves that nothing changed in between.
	p, err := s.prepare(ctx, s.DB.SQL(), in)
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	err = admin(ctx, func(tx *sql.Tx, actor string) error {
		if p.Confirm {
			if err := approval.RequireConfirmation(ctx, tx, now, p.Rule()); err != nil {
				return err
			}
		}
		row := p.row
		row.Reverted = nil
		entries := map[string]*store.SavedSetting{}
		for key, value := range p.values {
			d, _ := Find(key)
			if value == nil && !d.Reviewed {
				entries[key] = nil
				continue
			}
			e := &store.SavedSetting{Value: p.next[key], Start: s.Start[key], By: actor, AtMs: store.Ms(now)}
			if d.Reviewed && !bytes.Equal(e.Value, s.Running[key]) {
				e.From = s.Running[key]
			}
			entries[key] = e
		}
		if p.Trial {
			tried := map[string]*store.SavedSetting{}
			for key, e := range entries {
				if p.tried[key] {
					tried[key] = e
					delete(entries, key)
				}
			}
			row.Trial = &store.SettingsTrial{Revision: row.Revision + 1, State: store.TrialSaved, By: actor, AtMs: store.Ms(now), Values: tried}
		}
		if len(entries) != 0 {
			// Only the changes since the start of this process are compared at
			// the next one.
			for key, saved := range row.Saved {
				if bytes.Equal(saved.Value, s.Running[key]) {
					saved.From = nil
					row.Saved[key] = saved
				}
			}
			merge(row.Saved, entries)
		}
		if _, err := store.PutServerSettings(ctx, tx, row); err != nil {
			return stale(err)
		}
		changes := map[string]any{}
		for _, line := range p.Lines {
			changes[line.Key] = map[string]any{"before": line.From, "after": line.To}
		}
		detail := map[string]any{"changes": changes, "trial": p.Trial}
		if len(p.used)+len(p.discarded) != 0 {
			detail["decision_after_restore"] = map[string]any{"used": p.used, "discarded": p.discarded}
		}
		detail = Hidden(detail)
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "server_settings.changed", ObjectType: object, ObjectID: "server", Outcome: audit.OutcomeOK, Detail: detail})
	})
	if err == nil {
		s.Reload()
	}
	return err
}

func stale(err error) error {
	if errors.Is(err, store.ErrConflict) {
		return conflict("the server settings changed after you opened them. Reload the page and try again")
	}
	return err
}

func merge(saved map[string]store.SavedSetting, entries map[string]*store.SavedSetting) {
	for key, e := range entries {
		if e == nil {
			delete(saved, key)
		} else {
			saved[key] = *e
		}
	}
}

// waiting refuses an answer to a trial that is not the current one. Between
// the page and its answer somebody else can have ended it and started another.
func waiting(row store.ServerSettings, trial int64) error {
	switch {
	case row.Trial == nil:
		return conflict("this change of the console address was already kept or taken back")
	case row.Trial.Revision != trial:
		return conflict("another change of the console address was started in the meantime. Read it before you answer")
	}
	return nil
}

// Confirm keeps the values of the trial the administrator saw. host is the
// Host of the request that confirms: it proves that the new address works for
// this administrator.
func (s *Service) Confirm(ctx context.Context, trial int64, host string, admin Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return admin(ctx, func(tx *sql.Tx, actor string) error {
		row, err := store.GetServerSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := waiting(row, trial); err != nil {
			return err
		}
		if ends := s.ends.Load(); !s.trial || row.Trial.State != store.TrialServing || ends == nil || s.Clock.Elapsed() >= *ends {
			return conflict("this change of the console address cannot be kept now. The server is starting with it, or its time is over")
		}
		if _, moved := row.Trial.Values["public_url"]; moved {
			if u, err := url.Parse(s.PublicURL); err == nil && u.Host != "" && !sameAuthority(host, u.Host) {
				return conflict("open the console at %s and confirm the change there", s.PublicURL)
			}
			// The older choice among the allowed names is replaced for good.
			if _, err := store.SetServerConsoleAddress(ctx, tx, "", ""); err != nil {
				return err
			}
		}
		keys := slices.Sorted(maps.Keys(row.Trial.Values))
		merge(row.Saved, row.Trial.Values)
		row.Trial = nil
		if _, err := store.PutServerSettings(ctx, tx, row); err != nil {
			return stale(err)
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "server_settings.confirmed", ObjectType: object, ObjectID: "server",
			Outcome: audit.OutcomeOK, Detail: map[string]any{"settings": keys, "address": host}})
	})
}

func sameAuthority(a, b string) bool {
	plain := func(s string) string { return strings.TrimSuffix(strings.ToLower(s), ":443") }
	return plain(a) == plain(b)
}

// Undo takes the trial the administrator saw back at once.
func (s *Service) Undo(ctx context.Context, trial int64, admin Transaction) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.finish(ctx, trial, admin, EndedByAdmin)
}

func (s *Service) finish(ctx context.Context, trial int64, admin Transaction, reason string) error {
	err := admin(ctx, func(tx *sql.Tx, actor string) error {
		row, err := store.GetServerSettings(ctx, tx)
		if err != nil {
			return err
		}
		if err := waiting(row, trial); err != nil {
			return err
		}
		return s.end(ctx, tx, row, actor, reason)
	})
	if err == nil {
		s.Reload()
	}
	return err
}

func (s *Service) end(ctx context.Context, tx *sql.Tx, row store.ServerSettings, actor, reason string) error {
	keys := slices.Sorted(maps.Keys(row.Trial.Values))
	row.Trial, row.Reverted = nil, &store.SettingsReverted{Reason: reason, Keys: keys, AtMs: store.Ms(s.Clock.Now())}
	if _, err := store.PutServerSettings(ctx, tx, row); err != nil {
		return stale(err)
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "server_settings.reverted", ObjectType: object, ObjectID: "server",
		Outcome: audit.OutcomeOK, Detail: map[string]any{"settings": keys, "reason": reason}})
}

func (s *Service) system(ctx context.Context, change func(tx *sql.Tx, actor string) error) error {
	return s.DB.Tx(ctx, func(tx *sql.Tx) error { return change(tx, systemID) })
}

// Starting records that a start tries the values of the trial. If the server
// does not get as far as Serving, the next start drops them.
func Starting(ctx context.Context, db *store.DB) error {
	return db.Tx(ctx, func(tx *sql.Tx) error {
		row, err := store.GetServerSettings(ctx, tx)
		if err != nil || row.Trial == nil || row.Trial.State == store.TrialServing {
			return err
		}
		row.Trial.State = store.TrialStarting
		_, err = store.PutServerSettings(ctx, tx, row)
		return err
	})
}

// Settle runs once per start, when the server is about to serve: it records a
// trial that ended and keeps the alert about saved values that do not apply.
func (s *Service) Settle(ctx context.Context) error {
	if s.Plan.Ended != "" {
		if err := s.system(ctx, func(tx *sql.Tx, actor string) error {
			row, err := store.GetServerSettings(ctx, tx)
			if err != nil || row.Trial == nil {
				return err
			}
			return s.end(ctx, tx, row, actor, s.Plan.Ended)
		}); err != nil {
			return err
		}
	}
	if len(s.Plan.Held) == 0 {
		return s.Audit.CloseAlert(ctx, s.DB.SQL(), "system", object, ConditionNotApplied)
	}
	var decide, lines []string
	for _, key := range slices.Sorted(maps.Keys(s.Plan.Held)) {
		d, _ := Find(key)
		name := d.Place()
		if reason := s.Plan.Held[key]; reason == HeldRestored {
			decide = append(decide, name)
		} else {
			lines = append(lines, name+": "+reason)
		}
	}
	var message []string
	if n := len(decide); n != 0 {
		wait := fmt.Sprintf("%d settings wait", n)
		if n == 1 {
			wait = "1 setting waits"
		}
		message = append(message, "After the restore, "+wait+" for you: "+strings.Join(decide, ", ")+". They allow more than the configuration file, so the server uses the start values until you decide under Settings, Server settings.")
	}
	if len(lines) != 0 {
		message = append(message, "The server does not use every saved setting. Settings, Server settings shows what applies instead. "+strings.Join(lines, " "))
	}
	return s.Audit.RaiseAlert(ctx, s.DB.SQL(), "system", object, ConditionNotApplied, Hidden(strings.Join(message, " ")))
}

// Serving starts the time of a trial. The caller answers requests by now.
func (s *Service) Serving(ctx context.Context) error {
	if !s.Plan.Trial {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var rest time.Duration
	err := s.system(ctx, func(tx *sql.Tx, _ string) error {
		row, err := store.GetServerSettings(ctx, tx)
		if err != nil || row.Trial == nil {
			return err
		}
		now := s.Clock.Now()
		if row.Trial.State == store.TrialServing {
			// A restart during the trial. Only the time that was left goes on.
			if rest = store.T(row.Trial.DeadlineMs).Sub(now); rest > TrialTime {
				rest = 0
			}
			return nil
		}
		rest = TrialTime
		row.Trial.State, row.Trial.DeadlineMs = store.TrialServing, store.Ms(now.Add(rest))
		_, err = store.PutServerSettings(ctx, tx, row)
		return err
	})
	if err != nil {
		return err
	}
	ends := s.Clock.Elapsed() + rest
	s.ends.Store(&ends)
	s.trial = true
	return nil
}

// Watch ends a trial nobody confirmed and carries out orders of the reset
// command until ctx ends.
func (s *Service) Watch(ctx context.Context, failed func(error)) {
	for {
		if err := s.look(ctx); err != nil && ctx.Err() == nil {
			failed(err)
		}
		if s.Clock.Sleep(ctx, watchEvery) != nil {
			return
		}
	}
}

func (s *Service) look(ctx context.Context) error {
	if s.Reloading != nil && s.Reloading() {
		return nil
	}
	if s.Orders != nil {
		if orders := s.Orders(); len(orders) != 0 {
			return s.reset(ctx, orders)
		}
	}
	if s.ends.Load() == nil {
		// Without its time a trial would never end, and nobody could confirm it.
		if err := s.Serving(ctx); err != nil {
			return err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.trial {
		return nil
	}
	row, err := store.GetServerSettings(ctx, s.DB.SQL())
	if err != nil || row.Trial == nil {
		if err == nil {
			s.trial = false
		}
		return err
	}
	if s.Clock.Elapsed() < *s.ends.Load() {
		return nil
	}
	return s.finish(ctx, row.Trial.Revision, s.system, EndedNotReached)
}

// reset carries out every order of the person on the server. One that fails
// stays and is tried again; it does not keep the others back.
func (s *Service) reset(ctx context.Context, orders []Order) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var failed []error
	restart := false
	for _, order := range orders {
		changed, err := ApplyOrder(ctx, s.DB, s.Audit, s.Clock.Now(), order)
		if err != nil {
			failed = append(failed, err)
			continue
		}
		s.OrderDone(order)
		restart = restart || changed
	}
	if restart {
		s.Reload()
	}
	return errors.Join(failed...)
}

// WithOrder is row after an order, before the order is stored.
func WithOrder(row store.ServerSettings, order Order) store.ServerSettings {
	row.Saved = maps.Clone(row.Saved)
	if d, ok := Find(order.Key); ok && d.Editable() {
		resetKey(&row, d)
	}
	return row
}

func resetKey(row *store.ServerSettings, d Definition) (changed bool) {
	if saved, ok := row.Saved[d.Key]; ok && !bytes.Equal(saved.Value, saved.Start) {
		changed = true
		// What waited after a restore was not in use.
		if waited := saved.Restored && Grants(d.Key, saved.Start, saved.Value); d.Reviewed && !waited {
			saved.Restored = false
			saved.From, saved.Value = saved.Value, saved.Start
			row.Saved[d.Key] = saved
		} else {
			delete(row.Saved, d.Key)
		}
	}
	if row.Trial != nil {
		if _, tried := row.Trial.Values[d.Key]; tried {
			row.Reverted = &store.SettingsReverted{Reason: EndedOnServer, Keys: slices.Sorted(maps.Keys(row.Trial.Values))}
			row.Trial, changed = nil, true
		}
	}
	return changed
}

// ApplyOrder removes the saved value of one setting, and a trial with it. It
// reports false when the setting already had its start value.
func ApplyOrder(ctx context.Context, db *store.DB, journal *audit.Writer, now time.Time, order Order) (changed bool, err error) {
	d, ok := Find(order.Key)
	if !ok || !d.Editable() {
		return false, Refuse(order.Key, "%s is not a setting of the console", order.Key)
	}
	err = db.Tx(ctx, func(tx *sql.Tx) error {
		row, err := store.GetServerSettings(ctx, tx)
		if err != nil {
			return err
		}
		changed = resetKey(&row, d)
		if changed && row.Reverted != nil && row.Reverted.AtMs == 0 {
			row.Reverted.AtMs = store.Ms(now)
		}
		if order.Key == "public_url" {
			selected, _, err := store.GetServerConsoleAddress(ctx, tx)
			if err != nil {
				return err
			}
			if selected != "" {
				if _, err := store.SetServerConsoleAddress(ctx, tx, "", ""); err != nil {
					return err
				}
				changed = true
			}
		}
		if !changed {
			return nil
		}
		if _, err := store.PutServerSettings(ctx, tx, row); err != nil {
			return err
		}
		return journal.AppendTx(ctx, tx, audit.Event{Actor: order.Actor, Action: "server_settings.reset", ObjectType: object, ObjectID: "server",
			Outcome: audit.OutcomeOK, Detail: map[string]any{"setting": order.Key}})
	})
	return changed && err == nil, err
}
