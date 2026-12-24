package store

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/templates"
)

type CertificateTemplate struct {
	ID            string `json:"id"`
	CAProfileID   string `json:"caProfileId"`
	Name          string `json:"name"`
	VersionID     string `json:"versionId,omitempty"`
	Version       int    `json:"version"`
	AssignedCount int    `json:"assignedCount"`
	OutdatedCount int    `json:"outdatedCount"`
	templates.Policy
}

func SeedCertificateTemplates(ctx context.Context, q Querier, caID, preset string) error {
	if _, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO certificate_templates(id,ca_profile_id,name)
		SELECT id,ca_profile_id,name FROM certificate_template_eligible_presets WHERE ca_profile_id=? AND (?='' OR preset=?)`,
		caID, preset, preset); err != nil {
		return err
	}
	_, err := q.ExecContext(ctx, `INSERT OR IGNORE INTO certificate_template_versions(id,template_id,version,policy)
		SELECT p.id || ':1', p.id, 1, p.policy FROM certificate_template_eligible_presets p
		JOIN certificate_templates t ON t.id=p.id WHERE p.ca_profile_id=? AND (?='' OR p.preset=?)`,
		caID, preset, preset)
	return err
}

const templateRows = `SELECT t.id,t.ca_profile_id,t.name,t.disabled,v.id,v.version,v.policy,
	(SELECT count(*) FROM certificates c WHERE c.template_id=t.id),
	(SELECT count(*) FROM certificates c WHERE c.template_id=t.id AND c.template_version_id<>v.id)
	FROM certificate_templates t JOIN certificate_template_versions v ON v.template_id=t.id`

const latestTemplateVersion = `v.version=(SELECT max(history.version) FROM certificate_template_versions history WHERE history.template_id=t.id)`

func scanCertificateTemplate(r interface{ Scan(...any) error }) (CertificateTemplate, error) {
	var t CertificateTemplate
	var raw string
	var disabled bool
	if err := r.Scan(&t.ID, &t.CAProfileID, &t.Name, &disabled, &t.VersionID, &t.Version, &raw, &t.AssignedCount, &t.OutdatedCount); err != nil {
		return t, notFound(err)
	}
	if err := json.Unmarshal([]byte(raw), &t.Policy); err != nil {
		return t, fmt.Errorf("decode certificate template: %w", err)
	}
	t.Disabled = disabled
	return t, nil
}

func GetCertificateTemplate(ctx context.Context, q Querier, caID, id string) (CertificateTemplate, error) {
	return scanCertificateTemplate(q.QueryRowContext(ctx, templateRows+` WHERE t.ca_profile_id=? AND t.id=? AND `+latestTemplateVersion, caID, id))
}

func CertificateTemplatePinLabel(ctx context.Context, q Querier, cert Certificate) (name string, version int, err error) {
	pins, err := CertificateTemplatePins(ctx, q, []Certificate{cert})
	if err != nil {
		return "", 0, err
	}
	pin, ok := pins[cert.ID]
	if !ok {
		return "", 0, ErrNotFound
	}
	return pin.Name, pin.Version, nil
}

// TemplatePin names the template version a certificate is pinned to.
type TemplatePin struct {
	Name    string
	Version int
}

// CertificateTemplatePins reads the pins of several certificates. One without a
// template, or whose template does not belong to its CA, has none.
func CertificateTemplatePins(ctx context.Context, q Querier, certs []Certificate) (map[string]TemplatePin, error) {
	type key struct{ ca, template, version string }
	wanted := map[key][]string{}
	versions := []string{}
	for _, c := range certs {
		if c.TemplateID != "" {
			k := key{c.CAProfileID, c.TemplateID, c.TemplateVersionID}
			wanted[k], versions = append(wanted[k], c.ID), append(versions, c.TemplateVersionID)
		}
	}
	out := map[string]TemplatePin{}
	if len(versions) == 0 {
		return out, nil
	}
	rows, err := q.QueryContext(ctx, `SELECT t.ca_profile_id,t.id,v.id,t.name,v.version FROM certificate_templates t
		JOIN certificate_template_versions v ON v.template_id=t.id WHERE v.id IN (SELECT value FROM json_each(?))`, jsonString(versions))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var k key
		var pin TemplatePin
		if err := rows.Scan(&k.ca, &k.template, &k.version, &pin.Name, &pin.Version); err != nil {
			return nil, err
		}
		for _, id := range wanted[k] {
			out[id] = pin
		}
	}
	return out, rows.Err()
}

func ListCertificateTemplates(ctx context.Context, q Querier, caID string) ([]CertificateTemplate, error) {
	rows, err := q.QueryContext(ctx, templateRows+` WHERE t.ca_profile_id=? AND `+latestTemplateVersion+` ORDER BY t.name,t.id`, caID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []CertificateTemplate{}
	for rows.Next() {
		t, err := scanCertificateTemplate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func CreateCertificateTemplate(ctx context.Context, q Querier, t CertificateTemplate) error {
	if _, err := q.ExecContext(ctx, `INSERT INTO certificate_templates(id,ca_profile_id,name,disabled) VALUES(?,?,?,?)`,
		t.ID, t.CAProfileID, t.Name, t.Disabled); err != nil {
		return mapUnique(err)
	}
	return appendTemplateVersion(ctx, q, t)
}

func UpdateCertificateTemplate(ctx context.Context, q Querier, t CertificateTemplate) error {
	res, err := q.ExecContext(ctx, `UPDATE certificate_templates SET name=?,disabled=? WHERE ca_profile_id=? AND id=?`,
		t.Name, t.Disabled, t.CAProfileID, t.ID)
	if err != nil {
		return mapUnique(err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return appendTemplateVersion(ctx, q, t)
}

func appendTemplateVersion(ctx context.Context, q Querier, t CertificateTemplate) error {
	t.Disabled = false
	_, err := q.ExecContext(ctx, `INSERT INTO certificate_template_versions(id,template_id,version,policy)
		SELECT ?,?,coalesce(max(version),0)+1,? FROM certificate_template_versions WHERE template_id=?`,
		NewID("tpv"), t.ID, jsonString(t.Policy), t.ID)
	return err
}

func UpdateCertificatePin(ctx context.Context, q Querier, cert Certificate) error {
	var identity any
	if cert.Identity != nil {
		identity = jsonString(cert.Identity)
	}
	_, err := q.ExecContext(ctx, `UPDATE certificates SET template_id=NULLIF(?,''), template_version_id=NULLIF(?,''), identity=? WHERE id=?`,
		cert.TemplateID, cert.TemplateVersionID, identity, cert.ID)
	return err
}

func DeleteCertificateTemplate(ctx context.Context, q Querier, caID, id string) error {
	var assigned bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM certificates WHERE template_id=? AND ca_profile_id=?)`,
		id, caID).Scan(&assigned); err != nil {
		return err
	}
	if assigned {
		return fmt.Errorf("%w: this template has assigned certificates", ErrConflict)
	}
	res, err := q.ExecContext(ctx, `DELETE FROM certificate_templates WHERE ca_profile_id=? AND id=?`, caID, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); n == 0 && err == nil {
		return ErrNotFound
	} else {
		return err
	}
}

// CheckCertificateTemplate uses the immutable policy chosen for this certificate.
func CheckCertificateTemplate(ctx context.Context, q Querier, cert Certificate) (templates.Policy, error) {
	if cert.TemplateID == "" {
		return templates.Policy{}, nil
	}
	t, err := scanCertificateTemplate(q.QueryRowContext(ctx, templateRows+` WHERE t.ca_profile_id=? AND t.id=? AND v.id=?`,
		cert.CAProfileID, cert.TemplateID, cert.TemplateVersionID))
	if err != nil {
		return t.Policy, err
	}
	t.Disabled = false
	if cert.Identity == nil {
		return t.Policy, &templates.Refusal{Reason: "identity_missing", Field: "sans", Message: "The certificate template requires a saved subject and SAN selection."}
	}
	return t.Policy, t.Check(*cert.Identity, pki.KeyPolicy(cert.KeyPolicy))
}
