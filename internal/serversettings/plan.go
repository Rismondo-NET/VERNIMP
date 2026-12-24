package serversettings

import (
	"bytes"
	"encoding/json"
	"maps"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// Values are settings by the key of the configuration file.
type Values map[string]json.RawMessage

// Plan is which of the saved values the server uses.
type Plan struct {
	// Values replace the start values of the configuration file.
	Values Values
	// Held names saved values that do not apply, with the reason.
	Held map[string]string
	// Trial: Values contain a change that is not confirmed yet.
	Trial bool
	// Ended is why the stored trial has to end now. Its values do not apply.
	Ended string
}

// The reasons the console shows. They are complete sentences.
const (
	HeldStartChanged = "The start value in the configuration file changed after this was saved, so the server uses the start value. Save the setting again to use your value."

	// HeldRestored is not an error. The value waits for a decision.
	HeldRestored = "This value comes from the restored backup and allows more than the start value. The server uses the start value until you decide."

	EndedNotReached = "Nobody confirmed the change at the new address in time."
	EndedClock      = "The time of day on the server was changed, so the time for the confirmation could not be measured."
	EndedNoStart    = "The server could not start with the change."
	EndedStart      = "The configuration file on the server changed in the meantime."
	EndedByAdmin    = "An administrator took the change back."
	EndedOnServer   = "The change was taken back on the server."
)

// Decide chooses the values from the start values and the database row. It
// never fails: a saved value that cannot be used is held, and the start value
// of the file applies. A setting in unavailable has no effect in this kind of
// installation: its saved value stays stored and is neither used nor reported.
func Decide(start Values, row store.ServerSettings, unavailable map[string]string, now time.Time) Plan {
	p := Plan{Values: Values{}, Held: map[string]string{}}
	for key, saved := range row.Saved {
		d, known := Find(key)
		switch {
		case !known || !d.Editable() || unavailable[key] != "":
			// It stays stored for the version or installation that uses it. If
			// that is this one some day, a restored value waits then.
		case waits(key, saved, start, unavailable):
			p.Held[key] = HeldRestored
		case !bytes.Equal(saved.Start, start[key]) && !(saved.Restored && d.grants != nil):
			// A restored value that allows nothing more applies in any case. The
			// start value in its place could allow more than it.
			p.Held[key] = HeldStartChanged
		default:
			p.Values[key] = saved.Value
		}
	}
	t := row.Trial
	if t == nil {
		return p
	}
	switch {
	case t.State == store.TrialStarting:
		p.Ended = EndedNoStart
	case t.State == store.TrialServing && !now.Before(store.T(t.DeadlineMs)):
		p.Ended = EndedNotReached
	case t.State == store.TrialServing && store.T(t.DeadlineMs).Sub(now) > TrialTime:
		p.Ended = EndedClock // more time left than there ever was
	}
	for key, value := range t.Values {
		if d, known := Find(key); !known || !d.Trial || value != nil && !bytes.Equal(value.Start, start[key]) {
			p.Ended = EndedStart
		}
	}
	if p.Ended != "" {
		return p
	}
	return p.WithTrial(t)
}

// waits reports whether an administrator has to decide about a saved value
// here: it came with a backup, allows something that the start value does not,
// and has an effect in this installation. The page, the alert and the
// check of a decision all ask this.
func waits(key string, saved store.SavedSetting, start Values, unavailable map[string]string) bool {
	return saved.Restored && unavailable[key] == "" && Grants(key, start[key], saved.Value)
}

// WithTrial is the plan with the values of a trial in place of its own.
func (p Plan) WithTrial(t *store.SettingsTrial) Plan {
	p.Trial, p.Values, p.Held = true, maps.Clone(p.Values), maps.Clone(p.Held)
	for key, value := range t.Values {
		delete(p.Held, key)
		if value == nil {
			delete(p.Values, key)
		} else {
			p.Values[key] = value.Value
		}
	}
	return p
}

// Hold takes one saved value out of the plan.
func (p Plan) Hold(key, reason string) Plan {
	p.Values, p.Held = maps.Clone(p.Values), maps.Clone(p.Held)
	delete(p.Values, key)
	p.Held[key] = reason
	return p
}

// TurnOff leaves out the start value of the file, because the console could not
// be reached with it.
func (p Plan) TurnOff(key, reason string) Plan {
	p.Values, p.Held = maps.Clone(p.Values), maps.Clone(p.Held)
	p.Values[key] = json.RawMessage(`""`)
	if p.Held[key] == "" || p.Held[key] == HeldStartChanged {
		p.Held[key] = reason
	}
	return p
}
