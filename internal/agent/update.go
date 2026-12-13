package agent

import (
	"errors"
	"regexp"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
)

const (
	updateStaging    = "staging"
	updatePrepared   = "prepared"
	updateTrial      = "trial"
	updateRollback   = "rollback"
	updateCommitted  = "committed"
	updateRolledBack = "rolled_back"
	updateTrialTime  = 10 * time.Minute
)

var updateIDPattern = regexp.MustCompile(`^wau_[a-z0-9]{1,60}$`)
var agentVersionPattern = regexp.MustCompile(`^[A-Za-z0-9.+-]{1,32}$`)

type updateTarget struct {
	ID                     string `json:"id"`
	Version                string `json:"version"`
	SHA256                 string `json:"sha256"`
	RollbackOverrideSHA256 string `json:"rollback_override_sha256,omitempty"`
}

type updatePoll struct {
	ID              string
	RolledBack      bool
	Committed       bool
	RollbackRefused bool
	Paused          bool
}

type agentUpdater interface {
	poll() (updatePoll, error)
	acknowledge(updatePoll) error
	stage(updateTarget, time.Time) error
}

func updatePolicy(value string) string {
	switch value {
	case "off", "manual", "automatic":
		return value
	default:
		return ""
	}
}

func (t updateTarget) valid() bool {
	return updateIDPattern.MatchString(t.ID) && agentrelease.ValidVersion(t.Version) && agentrelease.ValidSHA256(t.SHA256)
}

type updatePlan struct {
	ID              string    `json:"id"`
	PreviousVersion string    `json:"previous_version"`
	NextVersion     string    `json:"next_version"`
	OldSHA256       string    `json:"old_sha256"`
	NewSHA256       string    `json:"new_sha256"`
	Phase           string    `json:"phase"`
	PreparedUntil   time.Time `json:"prepared_until"`
	Deadline        time.Time `json:"deadline,omitzero"`
	PrivateImages   bool      `json:"private_images,omitempty"`
}

func (p updatePlan) valid() bool {
	target := updateTarget{ID: p.ID, Version: p.NextVersion, SHA256: p.NewSHA256}
	if !target.valid() || !agentVersionPattern.MatchString(p.PreviousVersion) || p.PreviousVersion == p.NextVersion ||
		!agentrelease.ValidSHA256(p.OldSHA256) || p.OldSHA256 == p.NewSHA256 || p.PreparedUntil.IsZero() {
		return false
	}
	switch p.Phase {
	case updateStaging, updatePrepared, updateRollback, updateRolledBack:
		return true
	case updateTrial, updateCommitted:
		return !p.Deadline.IsZero()
	default:
		return false
	}
}

type updateSlot string

const (
	updateActive   updateSlot = ""
	updateNext     updateSlot = "next"
	updatePrevious updateSlot = "previous"
	updateRejected updateSlot = "rejected"
	updateWatchdog updateSlot = "watchdog"
)

// Each move preserves the displaced image. The next invocation reads the
// actual file hashes to resume from either side of an interrupted rename.
type updateMachine struct {
	save         func(updatePlan) error
	digest       func(updateSlot) (string, error)
	move         func(updateSlot, updateSlot) error
	stop         func() error
	start        func() error
	acknowledged func() (bool, error)
}

func (m updateMachine) advance(p updatePlan, now time.Time) (bool, error) {
	switch p.Phase {
	case updatePrepared:
		p.Phase, p.Deadline = updateTrial, now.Add(updateTrialTime)
		if !p.PreparedUntil.IsZero() && !now.Before(p.PreparedUntil) {
			p.Phase = updateRollback
		}
		return false, m.save(p)
	case updateTrial:
		ack, err := m.acknowledged()
		if err != nil {
			return false, err
		}
		overdue := !now.Before(p.Deadline) || now.Before(p.Deadline.Add(-updateTrialTime-time.Minute))
		if overdue && !ack {
			p.Phase = updateRollback
			return false, m.save(p)
		}
		if err := m.selectImage(p.NewSHA256, p.OldSHA256, updateNext, updatePrevious, overdue); err != nil {
			if !overdue {
				return false, err
			}
			p.Phase = updateRollback
			return false, m.save(p)
		}
		if ack {
			p.Phase = updateCommitted
			return false, m.save(p)
		}
		return false, nil
	case updateRollback:
		if err := m.selectImage(p.OldSHA256, p.NewSHA256, updatePrevious, updateRejected, false); err != nil {
			return false, err
		}
		p.Phase = updateRolledBack
		return false, m.save(p)
	case updateCommitted, updateRolledBack:
		return true, nil
	default:
		return false, errors.New("invalid agent update phase")
	}
}

func (m updateMachine) selectImage(want, other string, source, displaced updateSlot, overdue bool) error {
	active, err := m.digest(updateActive)
	if err != nil {
		return err
	}
	if active == want {
		return m.start()
	}
	if overdue {
		return errors.New("agent update trial expired before activation")
	}
	if active != "" && active != other {
		return errors.New("unrecognized installed agent")
	}
	next, err := m.digest(source)
	if err != nil {
		return err
	}
	if next != want {
		return errors.New("agent update image is missing or changed")
	}
	if err := m.stop(); err != nil {
		return err
	}
	if active != "" {
		if err := m.move(updateActive, displaced); err != nil {
			return errors.Join(err, m.restartAfterRename(other, want, displaced))
		}
	}
	if err := m.move(source, updateActive); err != nil {
		return errors.Join(err, m.restartAfterRename(other, want, displaced))
	}
	return m.start()
}

func (m updateMachine) restartAfterRename(previous, next string, displaced updateSlot) error {
	active, err := m.digest(updateActive)
	if err != nil {
		return err
	}
	switch active {
	case previous, next:
		return m.start()
	case "":
		digest, err := m.digest(displaced)
		if err != nil {
			return err
		}
		if digest != previous {
			return errors.New("cannot restore a verified image after the failed rename")
		}
		if err := m.move(displaced, updateActive); err != nil {
			return err
		}
		return m.start()
	default:
		return errors.New("unrecognized image after the failed rename")
	}
}
