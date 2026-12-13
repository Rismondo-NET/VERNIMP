package acme

import (
	"context"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ProbeClock reads the CA's directory for its time, when nothing has been heard
// from it for ClockProbeInterval on this server's clock. It is what an order
// reads first anyway, without the account: asking before the order is submitted
// means that a clock that is ahead places none and spends no approval. It says
// whether it asked; a CA that did not answer leaves what was known.
func (s *Issuer) ProbeClock(ctx context.Context, ca store.CAProfile) (bool, error) {
	if ca.Status == store.StatusCredentialRejected {
		return false, nil // nothing calls a CA that rejected the credential
	}
	if err := s.Environments.CheckStaging(ca.Environment, ca.DirectoryURL); err != nil {
		return false, err
	}
	now := s.Clock.Now()
	heard, ok, err := ReadClock(ctx, s.DB.SQL(), ca.ID, now)
	if err != nil {
		return false, err
	}
	// A time later than now says that the clock has been set back: ask.
	recent := func(at time.Time) bool { return !at.After(now) && now.Sub(at) < ClockProbeInterval }
	// The lock covers the decision to ask, not the asking: a CA that is slow to
	// answer holds up nobody else, and a second caller finds the time taken.
	due := func() bool {
		s.probeMu.Lock()
		defer s.probeMu.Unlock()
		if (ok && recent(heard.At)) || recent(s.probed[ca.ID]) {
			return false
		}
		if s.probed == nil {
			s.probed = map[string]time.Time{}
		}
		s.probed[ca.ID] = now
		return true
	}
	if !due() {
		return false, nil
	}
	ctx, cancel := clock.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	// The response is recorded by the connection, whatever it says.
	if _, err := s.connect(ctx, ca, "", nil); err != nil && s.Log != nil {
		s.Log.Warn("the CA could not be asked for its time", "ca_profile", ca.ID, "error", err.Error())
	}
	return true, nil
}
