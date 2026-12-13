package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/agentrelease"
)

var (
	errRollbackDigestRefused = errors.New("this agent previously rolled back the offered executable")
	errRollbackMarkerInvalid = errors.New("the local rollback record could not be verified")
)

func (u windowsUpdater) rollbackDigestPath(digest string) string {
	return filepath.Join(u.paths.state, "agent-rolled-back-"+digest)
}

func (u windowsUpdater) rememberRollbackDigest(p updatePlan) error {
	if !agentrelease.ValidSHA256(p.NewSHA256) {
		return errors.New("invalid rollback digest")
	}
	path := u.rollbackDigestPath(p.NewSHA256)
	err := u.verifyPath(path, false, false, false, false)
	if !updateMissing(err) {
		return err
	}
	return writeUpdateFile(path, []byte(p.NextVersion+"\n"))
}

func (u windowsUpdater) checkRollbackDigest(t updateTarget) error {
	if !agentrelease.ValidSHA256(t.SHA256) {
		return errors.New("invalid update digest")
	}
	err := u.verifyPath(u.rollbackDigestPath(t.SHA256), false, false, false, false)
	if updateMissing(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", errRollbackMarkerInvalid, err)
	}
	if t.RollbackOverrideSHA256 != t.SHA256 {
		return errRollbackDigestRefused
	}
	return nil
}

func (u windowsUpdater) rollbackRefusalPath() string {
	return filepath.Join(u.paths.state, "agent-update-refusal")
}

func (u windowsUpdater) readRollbackRefusal() (string, error) {
	raw, err := u.readFile(u.rollbackRefusalPath(), false, 64)
	if err != nil {
		return "", err
	}
	id := string(raw)
	if !updateIDPattern.MatchString(id) {
		return "", errors.New("invalid protected agent update refusal")
	}
	return id, nil
}

func (u windowsUpdater) acknowledgeRollbackRefusal(id string) error {
	pending, err := u.readRollbackRefusal()
	if err != nil || pending != id {
		return err
	}
	return os.Remove(u.rollbackRefusalPath())
}
