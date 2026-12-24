// Package setupguide records shared onboarding progress. Configuration remains
// with the product area that owns it.
package setupguide

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// The path to the first delivered certificate comes first, then what keeps the
// installation running without a person watching it.
var order = [...]string{
	"platform", "sources", "dns", "targets", "notifications", "signin", "policies",
}

// Steps of earlier versions that only informed, and where a guide that still
// stands on one of them continues. A new installation starts on "welcome",
// the default of the stored record.
func dropped() map[string]string {
	return map[string]string{"welcome": "platform", "administrator": "platform", "review": "policies"}
}

var (
	ErrConflict = errors.New("another administrator changed the setup guide")
	ErrInvalid  = errors.New("this action is not available on the current step")
)

// State describes the guide for the installation. AutoOpen is specific to the
// administrator who signed in.
type State struct {
	Step      string            `json:"step"`
	Steps     map[string]string `json:"steps"`
	Version   int64             `json:"version"`
	Fresh     bool              `json:"fresh"`
	Finished  bool              `json:"finished"`
	AutoOpen  bool              `json:"autoOpen"`
	UpdatedBy *string           `json:"updatedBy"`
	UpdatedAt *time.Time        `json:"updatedAt"`
}

// Progress owns the singleton setup record.
type Progress struct {
	DB    *store.DB
	Audit *audit.Writer
	Clock clock.Clock
}

func (p Progress) Read(ctx context.Context, actor string) (State, error) {
	return read(ctx, p.DB.SQL(), actor)
}

func read(ctx context.Context, q store.Querier, actor string) (State, error) {
	var s State
	var raw string
	var updatedMS *int64
	err := q.QueryRowContext(ctx, `SELECT step, steps_json, version, fresh, finished, updated_by, updated_ms,
		CASE WHEN fresh AND NOT shown THEN EXISTS (
			SELECT 1 FROM audit_log WHERE action = 'bootstrap.used' AND object_type = 'user' AND object_id = ?
		) ELSE 0 END
		FROM setup_guide WHERE id = 1`, actor).Scan(
		&s.Step, &raw, &s.Version, &s.Fresh, &s.Finished, &s.UpdatedBy, &updatedMS, &s.AutoOpen)
	if err != nil {
		return State{}, err
	}
	if err := json.Unmarshal([]byte(raw), &s.Steps); err != nil {
		return State{}, err
	}
	for step, next := range dropped() {
		if s.Step == step {
			s.Step = next
		}
		delete(s.Steps, step)
	}
	for _, step := range order {
		if s.Steps[step] == "" {
			s.Steps[step] = "untouched"
		}
	}
	if updatedMS != nil {
		at := time.UnixMilli(*updatedMS).UTC()
		s.UpdatedAt = &at
	}
	return s, nil
}

// Change commits the progress and its audit event in one immediate transaction.
// On a version conflict it returns the current state from that transaction.
func (p Progress) Change(ctx context.Context, actor string, version int64, action string) (State, error) {
	var state State
	err := p.DB.Tx(ctx, func(tx *sql.Tx) error {
		s, err := read(ctx, tx, actor)
		if err != nil {
			return err
		}
		state = s
		if version != s.Version {
			return ErrConflict
		}
		from := s.Step
		if err := s.apply(action); err != nil {
			return err
		}
		raw, err := json.Marshal(s.Steps)
		if err != nil {
			return err
		}
		now := time.UnixMilli(p.Clock.Now().UnixMilli()).UTC()
		s.Version++
		s.AutoOpen = false
		s.UpdatedBy, s.UpdatedAt = &actor, &now
		if _, err := tx.ExecContext(ctx, `UPDATE setup_guide
			SET shown=1, step=?, steps_json=?, version=?, finished=?, updated_by=?, updated_ms=? WHERE id=1`,
			s.Step, string(raw), s.Version, s.Finished, actor, now.UnixMilli()); err != nil {
			return err
		}
		if err := p.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "setup_guide.changed",
			ObjectType: "setup_guide", ObjectID: "installation", Detail: map[string]any{
				"action": action, "step": from, "state": s.Steps[from], "current_step": s.Step, "version": s.Version,
			}}); err != nil {
			return err
		}
		state = s
		return nil
	})
	return state, err
}

func (s *State) apply(action string) error {
	at := slices.Index(order[:], s.Step)
	if at < 0 {
		return errors.New("setup guide contains an unknown step")
	}
	last := len(order) - 1
	switch action {
	case "show":
		if !s.AutoOpen {
			return ErrInvalid
		}
	case "save":
		if at == last {
			return ErrInvalid
		}
		s.Steps[s.Step] = "saved"
	case "continue":
		if at == last {
			return ErrInvalid
		}
		s.Steps[s.Step], s.Step = "saved", order[at+1]
	case "defer":
		if at == last {
			return ErrInvalid
		}
		s.Steps[s.Step], s.Step = "deferred", order[at+1]
	case "back":
		if at == 0 {
			return ErrInvalid
		}
		s.Step = order[at-1]
	case "pause":
		// Record the decision, including when leaving from the first step.
	case "finish":
		if at != last {
			return ErrInvalid
		}
		s.Steps[s.Step], s.Finished = "saved", true
	default:
		return ErrInvalid
	}
	return nil
}
