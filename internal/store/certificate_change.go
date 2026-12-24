package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
)

// ChangeParam is the parameter of an issue job that changes its certificate.
const ChangeParam = "change"

// CertificateChange is what an order changes about its certificate. The order
// carries it, and the certificate takes it on with the version that the order
// brings: an order without a certificate changes nothing. Only what differs is
// set, so that everything else stays what the certificate says.
type CertificateChange struct {
	Names         []string      `json:"names,omitempty"`
	Identity      *pki.Identity `json:"identity,omitempty"`
	CAProfileID   string        `json:"caProfileId,omitempty"`
	DNSProfileIDs *[]string     `json:"dnsProfileIds,omitempty"`
	KeyPolicy     string        `json:"keyPolicy,omitempty"`
	Environment   string        `json:"environment,omitempty"`
	// Template is the template and its version, empty for the defaults of the CA.
	Template *[2]string `json:"template,omitempty"`
}

// ChangeOf is what turns old into next.
func ChangeOf(old, next Certificate) CertificateChange {
	var c CertificateChange
	if before, after := slices.Sorted(slices.Values(old.Names)), slices.Sorted(slices.Values(next.Names)); !slices.Equal(before, after) {
		c.Names = next.Names
	}
	if next.Identity != nil && JSONString(old.Identity) != JSONString(next.Identity) {
		c.Names, c.Identity = next.Names, next.Identity
	}
	if old.CAProfileID != next.CAProfileID {
		c.CAProfileID = next.CAProfileID
	}
	if !slices.Equal(old.DNSProfileIDs, next.DNSProfileIDs) {
		ids := append([]string{}, next.DNSProfileIDs...)
		c.DNSProfileIDs = &ids
	}
	if old.KeyPolicy != next.KeyPolicy {
		c.KeyPolicy = next.KeyPolicy
	}
	if old.Environment != next.Environment {
		c.Environment = next.Environment
	}
	if old.TemplateID != next.TemplateID || old.TemplateVersionID != next.TemplateVersionID {
		c.Template = &[2]string{next.TemplateID, next.TemplateVersionID}
	}
	return c
}

// Empty says that nothing would change.
func (c CertificateChange) Empty() bool { return JSONString(c) == "{}" }

func (c CertificateChange) apply(to Certificate) Certificate {
	if c.Names != nil {
		to.Names = c.Names
	}
	if c.Identity != nil {
		to.Identity = c.Identity
	}
	if c.CAProfileID != "" {
		to.CAProfileID = c.CAProfileID
	}
	if c.DNSProfileIDs != nil {
		to.DNSProfileIDs = *c.DNSProfileIDs
	}
	if c.KeyPolicy != "" {
		to.KeyPolicy = c.KeyPolicy
	}
	if c.Environment != "" {
		to.Environment = c.Environment
	}
	if c.Template != nil {
		to.TemplateID, to.TemplateVersionID = c.Template[0], c.Template[1]
	}
	return to
}

// CertificateForJob is the certificate as the job orders it.
func CertificateForJob(ctx context.Context, q Querier, id, job string) (Certificate, error) {
	c, err := GetCertificate(ctx, q, id)
	if err != nil {
		return c, err
	}
	var stored string
	err = q.QueryRowContext(ctx, `SELECT COALESCE(json_extract(params,'$.`+ChangeParam+`'),'') FROM jobs WHERE id=? AND kind='issue' AND subject_id=?`, job, id).Scan(&stored)
	if errors.Is(err, sql.ErrNoRows) || err == nil && stored == "" {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	var change CertificateChange
	if err := json.Unmarshal([]byte(stored), &change); err != nil {
		return c, fmt.Errorf("decode the change of a certificate: %w", err)
	}
	return change.apply(c), nil
}

// takeChange makes the certificate what the order of its new version says.
func takeChange(ctx context.Context, q Querier, certificateID, orderID string) error {
	var job string
	if err := q.QueryRowContext(ctx, `SELECT COALESCE((SELECT job_id FROM acme_orders WHERE id=?1),?1)`, orderID).Scan(&job); err != nil {
		return err
	}
	next, err := CertificateForJob(ctx, q, certificateID, job)
	if err != nil {
		return err
	}
	old, err := GetCertificate(ctx, q, certificateID)
	if err != nil || ChangeOf(old, next).Empty() {
		return err
	}
	return SetCertificateDefinition(ctx, q, old, next)
}

// SetCertificateDefinition changes what the next versions are issued as. The
// versions so far keep the CA that issued them, for delivery, rollback and
// revocation, and their key type.
func SetCertificateDefinition(ctx context.Context, q Querier, old, next Certificate) error {
	if _, err := q.ExecContext(ctx, `UPDATE versions SET ca_profile_id=COALESCE(ca_profile_id,NULLIF(?1,?2)),key_policy=COALESCE(key_policy,NULLIF(?3,?4))
		WHERE certificate_id=?5`, old.CAProfileID, next.CAProfileID, old.KeyPolicy, next.KeyPolicy, old.ID); err != nil {
		return err
	}
	var identity any
	if next.Identity != nil {
		identity = JSONString(next.Identity)
	}
	return changedOne(q.ExecContext(ctx, `UPDATE certificates SET names=?,identity=?,environment=?,ca_profile_id=?,dns_profile_ids=?,key_policy=?,template_id=NULLIF(?,''),template_version_id=NULLIF(?,'')
		WHERE id=? AND ca_profile_id=? AND key_policy=?`,
		JSONString(next.Names), identity, next.Environment, next.CAProfileID, JSONString(next.DNSProfileIDs), next.KeyPolicy, next.TemplateID, next.TemplateVersionID, old.ID, old.CAProfileID, old.KeyPolicy))
}
