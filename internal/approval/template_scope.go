package approval

import (
	"context"
	"errors"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const (
	ActionTemplateAssign  = "certificate_template_assign"
	ActionCATemplateLogon = "ca_template_logon"
	TemplateVersionType   = "certificate_template_version"
	// KeyComputerType names the connection of the computer that makes the private
	// key. An approval without it is for a key that VERNIMP makes.
	KeyComputerType = "key_computer"
)

// ErrTemplateVersionChanged means the proposed issuance pin is no longer current.
var ErrTemplateVersionChanged = errors.New("the certificate template version changed. Review the current certificate and submit again")

func (a Approval) templateVersion() string {
	for _, ref := range a.Objects {
		if ref.Type == TemplateVersionType {
			return ref.ID
		}
	}
	return ""
}

// withTemplatePin reads the template version that job issues with, or the one of
// the certificate without a job, and the computer that makes the private key.
func (s Scope) withTemplatePin(ctx context.Context, q store.Querier, job string) (Scope, error) {
	if s.Certificate == "" {
		return s, nil
	}
	c, err := store.CertificateForJob(ctx, q, s.Certificate, job)
	if errors.Is(err, store.ErrNotFound) {
		return s, nil
	}
	if err != nil {
		return s, err
	}
	custody, err := store.CertificateKeyCustody(ctx, q, c.ID)
	s.TemplateVersionID, s.keyComputer = c.TemplateVersionID, custody.ConnectionID
	return s, err
}

// keyComputers are the production objects that make the private keys of
// certificates, by certificate. Every order acts on such a computer, so every
// scope with the certificate involves it, whoever built the scope.
type keyComputers map[string][]string

func readKeyComputers(ctx context.Context, q store.Querier, certificates []string) (keyComputers, error) {
	rows, err := q.QueryContext(ctx, `WITH made AS (SELECT certificate_id,connection_profile_id AS connection FROM certificate_local_keys
			WHERE certificate_id IN (SELECT value FROM json_each(?1)))
		SELECT certificate_id,'connection profile '||id FROM made JOIN connection_profiles ON id=connection WHERE environment=?2
		UNION ALL SELECT certificate_id,'worker host '||id FROM made JOIN worker_hosts ON connection_id=connection WHERE environment=?2
		ORDER BY 1,2`, store.JSONString(certificates), store.EnvProduction)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := keyComputers{}
	for rows.Next() {
		var certificate, object string
		if err := rows.Scan(&certificate, &object); err != nil {
			return nil, err
		}
		out[certificate] = append(out[certificate], object)
	}
	return out, rows.Err()
}

func (s Scope) certificates() []string {
	if s.Certificate == "" {
		return s.Certificates
	}
	return append([]string{s.Certificate}, s.Certificates...)
}

func templateBoundAction(action string) bool {
	return action == ActionIssue || action == ActionRenew || action == ActionForceRenew
}
