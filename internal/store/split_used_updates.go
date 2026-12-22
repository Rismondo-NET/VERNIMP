package store

import (
	"encoding/json"
	"regexp"
)

// The automatic daily check runs as this actor (app/updates.go).
const splitUpdaterActor = "system:update"

var splitUpdateCommit = regexp.MustCompile(`^[0-9a-f]{40}$`)
var splitUpdateDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// splitUpdaterHistory replays the updater events a standard installation
// records in the local history: successful automatic checks (also before
// bootstrap.used) and completed console installations (prepare, ready,
// install with a fresh password, complete). The service serializes checks
// and requests, so no other updater event may fall inside one step. A
// failed, cancelled, unconfirmed or still active update, a manual check,
// a policy or token change and any other updater event are refused. The
// final row is bound separately by splitUpdateRow and transferable.
type splitUpdaterHistory struct {
	admin                    string
	state                    int
	checks                   int
	request, version         string
	commit, digest, previous string
	release                  int64
}

const (
	splitUpdaterIdle = iota
	splitUpdaterChecking
	splitUpdaterPreparing
	splitUpdaterPrepared
	splitUpdaterInstalling
)

// event applies one updater event. The caller checked the hash link, time
// order and detail size. session is the start of the admin's session, or 0.
func (h *splitUpdaterHistory) event(actor, action, kind, id, outcome, detail string, ts, session int64) bool {
	if kind != "system" || id != "platform_updates" || outcome != "ok" {
		return false
	}
	admin := actor == h.admin && session > 0
	if !admin && actor != splitUpdaterActor {
		return false
	}
	switch {
	case action == "update.check_intent" && !admin && h.state == splitUpdaterIdle && detail == "{}":
		h.state = splitUpdaterChecking
	case action == "update.check_result" && !admin && h.state == splitUpdaterChecking && detail == `{"cause":""}`:
		h.state = splitUpdaterIdle
		h.checks++
	case action == "update.prepare_requested" && admin && h.state == splitUpdaterIdle && h.checks > 0:
		var d struct {
			RequestID string `json:"request_id"`
			Version   string `json:"version"`
			ReleaseID int64  `json:"release_id"`
		}
		if json.Unmarshal([]byte(detail), &d) != nil || !splitUpdateID.MatchString(d.RequestID) ||
			!splitUpdateVersion.MatchString(d.Version) || d.ReleaseID <= 0 || d.RequestID == h.previous ||
			detail != jsonString(map[string]any{"request_id": d.RequestID, "version": d.Version, "release_id": d.ReleaseID}) {
			return false
		}
		h.state, h.request, h.version, h.release = splitUpdaterPreparing, d.RequestID, d.Version, d.ReleaseID
	case action == "update.root_result" && !admin && (h.state == splitUpdaterPreparing || h.state == splitUpdaterInstalling):
		return h.root(detail)
	case action == "update.install_requested" && admin && h.state == splitUpdaterPrepared:
		// A local administrator confirms with a fresh password inside the
		// session. A sign-in choice ("session_login") is not in this profile.
		var d struct {
			RequestID string `json:"request_id"`
			Version   string `json:"version"`
			ReleaseID int64  `json:"release_id"`
			At        int64  `json:"authenticated_ms"`
		}
		if json.Unmarshal([]byte(detail), &d) != nil || !splitUpdateID.MatchString(d.RequestID) ||
			d.RequestID == h.request || d.RequestID == h.previous || d.Version != h.version || d.ReleaseID != h.release ||
			d.At < session || d.At > ts || detail != jsonString(map[string]any{
			"request_id": d.RequestID, "version": d.Version, "release_id": d.ReleaseID,
			"authentication": "password", "authenticated_ms": d.At, "authentication_reused": false,
		}) {
			return false
		}
		h.state, h.previous, h.request = splitUpdaterInstalling, h.request, d.RequestID
	default:
		return false
	}
	return true
}

// root accepts only "Ready to install" for a prepare and "Update complete"
// on the requested version for an installation, both without a cause.
func (h *splitUpdaterHistory) root(detail string) bool {
	var d struct {
		RequestID string `json:"request_id"`
		State     string `json:"state"`
		Installed string `json:"installed"`
		Version   string `json:"version"`
		Commit    string `json:"commit"`
		Digest    string `json:"digest"`
	}
	if json.Unmarshal([]byte(detail), &d) != nil || d.RequestID != h.request || d.Version != h.version ||
		!splitUpdateVersion.MatchString(d.Installed) || !splitUpdateCommit.MatchString(d.Commit) ||
		!splitUpdateDigest.MatchString(d.Digest) || detail != jsonString(map[string]any{
		"request_id": d.RequestID, "state": d.State, "installed": d.Installed, "cause": "",
		"version": d.Version, "commit": d.Commit, "digest": d.Digest,
	}) {
		return false
	}
	if h.state == splitUpdaterPreparing {
		if d.State != "Ready to install" || d.Installed == d.Version {
			return false
		}
		h.state, h.commit, h.digest = splitUpdaterPrepared, d.Commit, d.Digest
		return true
	}
	if d.State != "Update complete" || d.Installed != d.Version || d.Commit != h.commit || d.Digest != h.digest {
		return false
	}
	h.state, h.previous = splitUpdaterIdle, h.request
	h.request, h.version, h.commit, h.digest, h.release = "", "", "", "", 0
	return true
}

// idle reports that no check or update is in flight.
func (h *splitUpdaterHistory) idle() bool { return h.state == splitUpdaterIdle }
