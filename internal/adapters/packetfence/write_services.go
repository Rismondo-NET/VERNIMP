package packetfence

import (
	"context"
	"encoding/json"
	"math/rand/v2"
	"net/http"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func restartPath(service string) string { return "/api/v1/service/" + service + "/restart" }

const restartWindow = 2 * time.Minute

type restartEvidence struct {
	PIDs       map[string]int `json:"pids"`
	DeadlineMS int64          `json:"deadline_ms"`
}

func services(kind string) []string {
	if kind == KindHTTP {
		return httpServices
	}
	return []string{radiusService}
}

type serviceStatus struct {
	Alive int    `json:"alive"`
	ID    string `json:"id"`
	PID   int    `json:"pid"`
}

func (s *session) serviceStatus(ctx context.Context, service string) (serviceStatus, error) {
	var status serviceStatus
	if err := s.call(ctx, http.MethodGet, "/api/v1/service/"+service+"/status", nil, &status); err != nil {
		return status, err
	}
	if status.ID != service {
		return status, remote.Errorf(remote.Terminal, "PacketFence API did not identify the requested service")
	}
	return status, nil
}

func (s *session) ready(ctx context.Context, service string, before int, desired string) error {
	for attempt := range 6 {
		status, err := s.serviceStatus(ctx, service)
		if err == nil && status.Alive == 1 && status.PID > 0 && status.PID != before &&
			(service != "api-frontend" || s.peerFingerprint == desired) {
			return nil
		}
		if err != nil && remote.KindOf(err) != remote.Retryable {
			return err
		}
		if attempt == 5 || s.target.Sleep == nil {
			break
		}
		delay := time.Duration(1<<attempt) * 200 * time.Millisecond
		if err := s.target.Sleep(ctx, delay+rand.N(delay/2)); err != nil {
			break
		}
	}
	return remote.Errorf(remote.Unknown, "PacketFence did not confirm that the restarted service came back")
}

func (a *Adapter) applySession(ctx context.Context, target adapters.Target, b adapters.Binding, desired string) (*session, error) {
	if err := a.CheckBinding(b); err != nil {
		return nil, err
	}
	s, err := login(ctx, target)
	if err != nil {
		return nil, err
	}
	if err := s.standalone(ctx); err != nil {
		s.close()
		return nil, err
	}
	current, err := s.certificate(ctx, b.Kind)
	if err != nil {
		s.close()
		return nil, err
	}
	if pki.Fingerprint(current.leaf) != desired {
		s.close()
		return nil, remote.Errorf(remote.Conflict, "PacketFence selection changed before service apply")
	}
	if err := s.confirmKey(ctx, b.Kind); err != nil {
		s.close()
		return nil, err
	}
	return s, nil
}

func (a *Adapter) CaptureApply(ctx context.Context, target adapters.Target, b adapters.Binding, change adapters.Change) (json.RawMessage, error) {
	if target.Now == nil {
		return nil, remote.Errorf(remote.Terminal, "PacketFence restart confirmation requires a clock")
	}
	s, err := a.applySession(ctx, target, b, change.To)
	if err != nil {
		return nil, err
	}
	defer s.close()
	pids := make(map[string]int)
	for _, service := range services(b.Kind) {
		before, err := s.serviceStatus(ctx, service)
		if err != nil {
			return nil, err
		}
		if before.Alive != 1 || before.PID <= 0 {
			return nil, remote.Errorf(remote.Retryable, "PacketFence affected service is not running")
		}
		pids[service] = before.PID
	}
	return json.Marshal(restartEvidence{PIDs: pids, DeadlineMS: target.Now().Add(restartWindow).UnixMilli()})
}

func readRestartEvidence(kind string, data json.RawMessage) restartEvidence {
	var evidence restartEvidence
	if json.Unmarshal(data, &evidence) != nil {
		return restartEvidence{}
	}
	if evidence.PIDs == nil {
		// Earlier journal rows have only a PID map. They allow one observation
		// and have no durable deadline for subsequent reads.
		if json.Unmarshal(data, &evidence.PIDs) != nil {
			return restartEvidence{}
		}
	}
	if len(evidence.PIDs) != len(services(kind)) {
		return restartEvidence{}
	}
	for _, service := range services(kind) {
		if evidence.PIDs[service] <= 0 {
			return restartEvidence{}
		}
	}
	return evidence
}

func (e restartEvidence) pending(target adapters.Target) error {
	if e.DeadlineMS != 0 && target.Now != nil {
		remaining := time.UnixMilli(e.DeadlineMS).Sub(target.Now())
		if 0 < remaining && remaining <= restartWindow {
			return &remote.Error{Kind: remote.Retryable, Msg: "PacketFence restart has not settled yet", RetryAfter: min(time.Second, remaining)}
		}
	}
	return nil
}

// Applied proves that each affected process changed after the recorded
// baseline. RADIUS still has no wire observation of the EAP certificate.
func (a *Adapter) Applied(ctx context.Context, target adapters.Target, b adapters.Binding, change adapters.Change) (bool, error) {
	evidence := readRestartEvidence(b.Kind, change.ApplyEvidence)
	if evidence.PIDs == nil {
		return false, nil
	}
	s, err := a.applySession(ctx, target, b, change.To)
	if err != nil {
		return false, err
	}
	defer s.close()
	for _, service := range services(b.Kind) {
		status, err := s.serviceStatus(ctx, service)
		if err != nil {
			return false, err
		}
		if status.Alive != 1 || status.PID <= 0 || status.PID == evidence.PIDs[service] {
			return false, evidence.pending(target)
		}
	}
	if b.Kind == KindHTTP && s.peerFingerprint != change.To {
		return false, evidence.pending(target)
	}
	return true, nil
}

// Apply restarts the named services in order after the journaled PID snapshot.
func (a *Adapter) Apply(ctx context.Context, target adapters.Target, b adapters.Binding, change adapters.Change) error {
	before := readRestartEvidence(b.Kind, change.ApplyEvidence).PIDs
	if before == nil {
		return remote.Errorf(remote.Terminal, "PacketFence apply requires a service PID baseline")
	}
	s, err := a.applySession(ctx, target, b, change.To)
	if err != nil {
		return err
	}
	defer s.close()
	for _, service := range services(b.Kind) {
		status, err := s.serviceStatus(ctx, service)
		if err != nil {
			return err
		}
		if status.Alive != 1 || status.PID != before[service] {
			return remote.Errorf(remote.Unknown, "PacketFence service changed since the restart intent was recorded")
		}
		err = s.write(ctx, http.MethodPost, restartPath(service), nil, nil)
		if err != nil && remote.KindOf(err) != remote.Unknown {
			return err
		}
		if err := s.ready(ctx, service, before[service], change.To); err != nil {
			return err
		}
	}
	return nil
}
