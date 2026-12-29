package awssecrets

import (
	"context"
	"crypto/sha256"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

func token(arn, operation string) string {
	return fmt.Sprintf("vernimp-%x", sha256.Sum224([]byte(arn+"\x00"+operation)))
}

func (*Adapter) UploadVersion(b adapters.Binding, operation string) string {
	return token(b.Params[ParamARN], operation)
}

func planned(c adapters.Change) string {
	for _, id := range c.Planned {
		if versionPattern.MatchString(id) {
			return id
		}
	}
	return ""
}

// UploadOutcome checks the durable operation before a repeat. A staged value
// still needs its conditional move. A moved value must never be promoted again.
func (a *Adapter) UploadOutcome(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change) (adapters.UploadOutcome, error) {
	var out adapters.UploadOutcome
	l, err := a.labels(ctx, t, b)
	if err != nil {
		return out, err
	}
	arn := b.Params[ParamARN]
	id, before := token(arn, c.OperationID), planned(c)
	if c.Restoring {
		id = before
		if id == "" {
			return out, problem(remote.Conflict, cause.SecretsPrevious)
		}
	}
	if l.current == id {
		v, err := a.version(ctx, t, arn, id, current)
		if err != nil {
			return out, err
		}
		if v.fingerprint != c.To || !c.Restoring && l.previous != before {
			return out, changed()
		}
		out.Ended = true
		return out, nil
	}
	if c.Restoring {
		if l.current != c.DeliveredVersion {
			return out, changed()
		}
		if l.previous != id {
			return out, problem(remote.Conflict, cause.SecretsPrevious)
		}
	} else if l.current != before || l.previous == id {
		return out, changed()
	}
	return out, nil
}

func (a *Adapter) Upload(ctx context.Context, t adapters.Target, b adapters.Binding, c adapters.Change, r adapters.Request) error {
	fp, err := a.Stage(ctx, t, r)
	if err != nil {
		return err
	}
	if c.To != fp || c.OperationID == "" {
		return unsupported()
	}
	if err := a.CheckTargetBinding(ctx, t, b); err != nil {
		return err
	}
	if _, err := a.Identity(ctx, t); err != nil {
		return err
	}
	arn := b.Params[ParamARN]
	l, err := a.labels(ctx, t, b)
	if err != nil {
		return err
	}
	var old certificate
	if l.current != "" {
		old, err = a.version(ctx, t, arn, l.current, current)
		if err != nil {
			return err
		}
	}
	id := token(arn, c.OperationID)
	if c.Restoring {
		id = planned(c)
	}
	if id != "" && old.id == id {
		if old.fingerprint != fp || !c.Restoring && l.previous != planned(c) {
			return changed()
		}
		return nil
	}
	if old.fingerprint != c.From {
		return changed()
	}
	if c.Restoring {
		if old.id != c.DeliveredVersion {
			return changed()
		}
		if id == "" || l.previous != id {
			return problem(remote.Conflict, cause.SecretsPrevious)
		}
		v, err := a.version(ctx, t, arn, id, previous)
		if err != nil {
			return err
		}
		if v.fingerprint != fp {
			return changed()
		}
	} else {
		if !slices.Equal(old.selection(), c.Planned) || l.previous == id {
			return changed()
		}
		if l.staged != "" && !versionPattern.MatchString(l.staged) {
			return foreign()
		}
		key, err := pki.ParsePKCS8(r.Key)
		if err != nil || pki.KeyMatchesCertificate(key, r.Bundle.Leaf) != nil {
			return problem(remote.Terminal, cause.VersionKeyUnavailable)
		}
		data := encode(r.Bundle, r.Key)
		defer clear(data)
		if len(data) > maxValue {
			return problem(remote.Terminal, cause.SecretsSize)
		}
		value := vault.NewSecret(data)
		defer value.Zero()
		// Keep the old selection until AWS checks RemoveFromVersionId. The
		// first version receives AWSCURRENT automatically, even with custom labels.
		if l.staged != id {
			var out struct {
				ARN, VersionId string
				VersionStages  []string
			}
			if err := a.call(ctx, t, put{arn, id, wireSecret{value}, []string{staged}}, &out); err != nil {
				return err
			}
			if out.ARN != arn || out.VersionId != id {
				return unanswered(true)
			}
		}
		v, err := a.stagedVersion(ctx, t, b, id, old.id)
		if err != nil {
			return afterWrite(err)
		}
		if v.fingerprint != fp || len(adapters.MissingIntermediates(r.Bundle, v.chain)) != 0 {
			return changed()
		}
	}
	if c.Restoring || old.id != "" {
		var out struct{ ARN string }
		if err := a.call(ctx, t, move{arn, current, id, old.id}, &out); err != nil {
			return err
		}
		if out.ARN != arn {
			return unanswered(true)
		}
	}
	out, err := a.UploadOutcome(ctx, t, b, c)
	if err != nil {
		return afterWrite(err)
	}
	if !out.Ended {
		return unanswered(true)
	}
	return nil
}

func afterWrite(err error) error {
	if remote.KindOf(err) == remote.Conflict {
		return err
	}
	return unanswered(true)
}
