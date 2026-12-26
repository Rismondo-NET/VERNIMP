package devserver

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// A development server has no installer-managed host: no release source and no
// root updater. These stand in for both, so that the updates page can be used
// against the real service. Nothing is fetched and nothing is installed.

const installedStandIn, offeredStandIn = "1.0.0", "2.0.0"

var releaseStandIn = updates.Candidate{Version: offeredStandIn, ReleaseID: 2, AssetID: 3, Size: 9_500_000, Commit: strings.Repeat("0123456789", 4), Digest: strings.Repeat("ab", 32)}

type releases struct{}

func (releases) Latest(context.Context, string, vault.Secret) (*updates.Candidate, error) {
	c := releaseStandIn
	c.Notes = "Example release notes.\n<em>Plain text</em>\n\n## Before you update\n\n- **Make a backup** and keep its matching key."
	c.Published = time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	return &c, nil
}

func (s *Server) updaterDir() string { return filepath.Join(s.tmp, "updater") }

// offerRelease configures a release source that has one newer release.
func (s *Server) offerRelease() error {
	if err := os.MkdirAll(filepath.Join(s.updaterDir(), updates.Inbox), 0o700); err != nil {
		return err
	}
	u := s.app.Service.Updates
	u.Dir, u.Repository, u.Version, u.Source = s.updaterDir(), "example/vernimp", installedStandIn, releases{}
	return nil
}

// takeUpdateRequest does what the root updater does first: it takes the waiting
// request out of the inbox and says it is working on it. It returns what was
// asked for.
func (s *Server) takeUpdateRequest() (map[string]string, error) {
	path := filepath.Join(s.updaterDir(), updates.Inbox, updates.RequestFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("no update request is waiting")
	}
	request, err := updates.ParseRequest(raw)
	if err != nil {
		return nil, err
	}
	request.Token.Zero()
	if err := os.Remove(path); err != nil {
		return nil, err
	}
	state := map[string]string{"prepare": updates.Preparing, "install": updates.Installing, "cancel": updates.Available}[request.Action]
	if request.Action == "install" {
		if err := os.WriteFile(filepath.Join(s.updaterDir(), updates.HoldFile), nil, 0o600); err != nil {
			return nil, err
		}
	}
	return map[string]string{"action": request.Action, "version": request.Version}, s.updaterReports(request.ID, state, installedStandIn)
}

// finishUpdateStep ends what takeUpdateRequest started.
func (s *Server) finishUpdateStep() error {
	status, err := updates.ReadStatus(s.updaterDir())
	if err != nil {
		return err
	}
	switch status.State {
	case updates.Preparing:
		return s.updaterReports(status.RequestID, updates.Prepared, installedStandIn)
	case updates.Installing:
		if err := os.Remove(filepath.Join(s.updaterDir(), updates.HoldFile)); err != nil {
			return err
		}
		s.app.Service.Updates.Version = offeredStandIn
		return s.updaterReports(status.RequestID, updates.Complete, offeredStandIn)
	}
	return errors.New("the updater has nothing under way")
}

func (s *Server) updaterReports(requestID, state, installed string) error {
	c := releaseStandIn
	raw, err := json.Marshal(updates.Status{RequestID: requestID, State: state, Installed: installed, Candidate: &c, ChangedAt: s.clk.Now()})
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(s.updaterDir(), updates.StatusFile), raw, 0o600)
}
