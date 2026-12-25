package lifecycle

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ACMEEdit is the administrator's edit snapshot. Never echo the original PEM
// text: legacy imports can contain unrelated material between certificates.
type ACMEEdit struct {
	Revision        string `json:"revision"`
	TLSRootsPEM     string `json:"tlsRootsPem"`
	IssuerRootsPEM  string `json:"issuerRootsPem"`
	DirectoryLocked bool   `json:"directoryLocked"`
}

func acmeRoots(value string) (string, error) {
	if value == "" {
		return "", nil
	}
	certs, err := pki.ParseCertificatesPEM([]byte(value))
	if err != nil {
		return "", invalid("enter a PEM list of public certificates for each set of roots")
	}
	return string(pki.EncodeCertificatesPEM(certs...)), nil
}

// Check the complete submitted list. The legacy PEM parser deliberately
// ignores other blocks, which could silently discard a damaged second root.
func submittedACMERoots(value string) (string, error) {
	normalized, err := acmeRoots(value)
	if err != nil {
		return "", err
	}
	if strings.Join(strings.Fields(normalized), "") != strings.Join(strings.Fields(value), "") {
		return "", invalid("enter only public PEM certificates, with no other data in the root list")
	}
	return normalized, nil
}

func ACMEEditSnapshot(p store.CAProfile) (ACMEEdit, error) {
	var v ACMEEdit
	var err error
	if v.TLSRootsPEM, err = acmeRoots(p.TLSRootsPEM); err != nil {
		return v, err
	}
	if v.IssuerRootsPEM, err = acmeRoots(p.IssuerRootsPEM); err != nil {
		return v, err
	}
	// A saved key can have an account even if the registration response was lost.
	v.DirectoryLocked = p.AccountURL != "" || p.AccountKeySecretID != "" || p.EABSecretID != "" || p.AbandonedOrders != 0
	v.Revision = fmt.Sprintf("%x", sha256.Sum256([]byte(store.JSONString([]any{
		p.ID, p.DirectoryURL, p.Environment, p.CatalogueID, p.PrivateDirectory, p.ContactEmail,
		p.AllowLoopback, p.AccountURL != "", p.EABSecretID != "", p.Status, v,
	}))))
	return v, nil
}

type ACMEProfileUpdate struct {
	Revision, DirectoryURL, ContactEmail, TLSRootsPEM, IssuerRootsPEM string
	AllowLoopback                                                     bool
}

func (a Acting) acmeProfile(ctx context.Context, id string) (store.CAProfile, error) {
	if err := a.allowWork(ctx, authz.Manage); err != nil {
		return store.CAProfile{}, err
	}
	if approval.IsMCP(ctx) {
		return store.CAProfile{}, authz.ErrRole
	}
	if err := requireGlobalAdministrator(ctx, a.s.DB.SQL(), a.who.ID); err != nil {
		return store.CAProfile{}, err
	}
	p, err := store.GetCAProfile(ctx, a.s.DB.SQL(), id)
	if err == nil && p.Source != store.CASourceACME {
		return p, invalid("choose an ACME profile")
	}
	if err == nil {
		err = refuseRetired(p.Name, p.Retired)
	}
	return p, err
}

func (a Acting) UpdateCAProfile(ctx context.Context, id string, in ACMEProfileUpdate) error {
	p, err := a.acmeProfile(ctx, id)
	if err != nil {
		return err
	}
	before, err := ACMEEditSnapshot(p)
	if err != nil {
		return err
	}
	stale := conflictf("the CA profile changed. Refresh Certificate authorities and review it again")
	if in.Revision != before.Revision {
		return stale
	}
	if in.ContactEmail != "" {
		addr, err := mail.ParseAddress(in.ContactEmail)
		if err != nil || addr.Address != in.ContactEmail {
			return invalid("enter one contact email address")
		}
	}
	if err := checkLoopback(p.Environment, in.AllowLoopback); err != nil {
		return err
	}
	if in.TLSRootsPEM, err = submittedACMERoots(in.TLSRootsPEM); err != nil {
		return err
	}
	if in.IssuerRootsPEM, err = submittedACMERoots(in.IssuerRootsPEM); err != nil {
		return err
	}
	s := a.s
	directory := p.DirectoryURL != in.DirectoryURL
	if directory {
		if before.DirectoryLocked {
			return conflictf("the account, credential or order history locks this directory. Add a separate CA profile")
		}
		if p.CatalogueID != "" {
			row, ok := s.Issuer.CACatalogue().ByID(p.CatalogueID)
			if !ok || row.DirectoryURL != "" {
				return conflictf("this catalogue entry has a fixed directory. Add a separate CA profile")
			}
		}
		u, err := url.Parse(in.DirectoryURL)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
			return invalid("enter an HTTPS directory URL without credentials or a fragment")
		}
		if row, ok := s.Issuer.CACatalogue().Requiring(p.CatalogueID, in.DirectoryURL); ok {
			return eabRequired(row)
		}
	}
	transport := in.TLSRootsPEM != before.TLSRootsPEM || p.AllowLoopback != in.AllowLoopback
	issuer := in.IssuerRootsPEM != before.IssuerRootsPEM
	securityChange := directory || transport || issuer
	if securityChange {
		_, private := s.Environments.PrivateACMEPolicy(in.DirectoryURL)
		if private != p.PrivateDirectory {
			return conflictf("keep the current private directory policy. Use a separate profile to change it")
		}
		if private && (in.TLSRootsPEM == "" || in.IssuerRootsPEM == "") {
			return invalid("a private directory requires both TLS server roots and issuing roots")
		}
		if err := s.Environments.CheckCA(ctx, s.Guard, p.Environment, in.DirectoryURL); err != nil {
			return err
		}
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		current, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if current != p {
			return stale
		}
		if securityChange {
			if err := s.checkACMEChange(ctx, tx, id, directory); err != nil {
				return err
			}
		}
		tlsRoots, issuerRoots := p.TLSRootsPEM, p.IssuerRootsPEM
		if in.TLSRootsPEM != before.TLSRootsPEM {
			tlsRoots = in.TLSRootsPEM
		}
		if issuer {
			issuerRoots = in.IssuerRootsPEM
		}
		_, err = tx.ExecContext(ctx, `UPDATE ca_profiles SET directory_url=?,contact_email=?,tls_roots_pem=?,issuer_roots_pem=?,allow_loopback=? WHERE id=?`,
			in.DirectoryURL, in.ContactEmail, tlsRoots, issuerRoots, in.AllowLoopback, id)
		if err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "ca_profile.updated", ObjectType: "ca_profile", ObjectID: id,
			Detail: map[string]any{"source": p.Source, "environment": p.Environment, "contact_changed": p.ContactEmail != in.ContactEmail, "directory_changed": directory,
				"tls_roots_changed": before.TLSRootsPEM != in.TLSRootsPEM, "issuer_roots_changed": issuer, "allow_loopback": in.AllowLoopback}})
	})
}

func (s *Service) checkACMEChange(ctx context.Context, tx *sql.Tx, id string, directory bool) error {
	held, err := store.ProfileApprovals(ctx, tx, "ca_profile", id, s.Clock.Now())
	if err != nil {
		return err
	}
	if len(held) != 0 {
		return conflictf("review and revoke active approvals for this CA or wait for them to expire before changing trust or the directory")
	}
	pending, err := acme.ProfileHasPendingOrders(ctx, tx, id)
	if err != nil {
		return err
	}
	if pending {
		return conflictf("reconcile the outstanding ACME order before changing trust or the directory")
	}
	// A spent single-use approval can still authorize a person to retry
	// the failed job. A fresh retry approval names just that job.
	var retry bool
	now := s.Clock.Now()
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM jobs j JOIN certificates c ON c.id=j.subject_id
		WHERE (c.ca_profile_id=?1 OR instr(j.params,?1)>0) AND j.subject_type='certificate' AND j.kind='issue' AND j.state='failed'
		AND (EXISTS (SELECT 1 FROM approvals a WHERE a.id=j.approval_id AND a.kind='single_use'
			AND a.state='used' AND a.used_ms>?2)
		OR EXISTS (SELECT 1 FROM approvals a,json_each(a.objects) r WHERE a.action='retry'
			AND a.state='active' AND a.superseded_by='' AND a.expires_ms>?3
			AND json_extract(r.value,'$.type')='job' AND json_extract(r.value,'$.id')=j.id))
	)`, id, store.Ms(now.Add(-approval.RetryWindow)), store.Ms(now)).Scan(&retry)
	if err != nil {
		return err
	}
	if retry {
		return conflictf("a failed issuance can still run under its approval. Review retry approvals and wait for the retry window to end")
	}
	var busy bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(
		SELECT 1 FROM jobs j JOIN certificates c ON c.id=j.subject_id WHERE (c.ca_profile_id=?1 OR instr(j.params,?1)>0)
			AND j.subject_type='certificate' AND j.kind='issue' AND j.state IN ('queued','running','needs_attention')
		UNION ALL SELECT 1 FROM certificate_requests WHERE state IN ('submitted','approved','running') AND json_extract(input,'$.caProfileId')=?1
	)`, id).Scan(&busy)
	if err != nil {
		return err
	}
	if busy {
		return conflictf("finish or cancel pending issuance and review certificate requests before changing trust or the directory")
	}
	if directory {
		for _, grant := range s.RequestPolicy.Preauthorized {
			if grant.CAProfileID == id {
				return conflictf("a server request rule names this CA. Review the rule before changing the directory")
			}
		}
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(
			SELECT 1 FROM acme_orders WHERE ca_profile_id=?1
			UNION ALL SELECT 1 FROM secrets WHERE object_id=?1 AND purpose='acme-account-key'
			UNION ALL SELECT 1 FROM team_ca_profiles WHERE ca_profile_id=?1
			UNION ALL SELECT 1 FROM ca_reissue_items i JOIN ca_reissues r ON r.id=i.reissue_id JOIN jobs j ON j.id=i.job_id
				JOIN certificates c ON c.id=i.certificate_id WHERE COALESCE(r.target_ca_profile_id,c.ca_profile_id)=?1 AND j.state='failed' -- a retry stays at the reviewed directory
		)`, id).Scan(&busy)
		if err != nil {
			return err
		}
		if busy {
			return conflictf("account or order history or a team assignment locks this directory. Use a separate CA profile")
		}
	}
	return nil
}

// TestCAProfile journals a read without admitting any account or order work.
func (a Acting) TestCAProfile(ctx context.Context, id string) (acme.DirectoryCheck, error) {
	var out acme.DirectoryCheck
	p, err := a.acmeProfile(ctx, id)
	if err != nil {
		return out, err
	}
	if p.Status != store.StatusOK {
		return out, conflictf("resolve the CA credential rejection before testing")
	}
	if p.AccountURL == "" && p.EABSecretID == "" {
		if row, ok := a.s.Issuer.CACatalogue().Requiring(p.CatalogueID, p.DirectoryURL); ok {
			return out, eabRequired(row)
		}
	}
	testID := store.NewID("ca_test")
	ev := audit.Event{Actor: a.who.ID, Action: "ca_profile.test.started", ObjectType: "ca_profile", ObjectID: id, Detail: map[string]any{"test_id": testID}}
	if err := a.s.Audit.Append(ctx, ev); err != nil {
		return out, err
	}
	out = a.s.Issuer.CheckDirectory(ctx, p)
	ev.Action = "ca_profile.test.finished"
	ev.Detail = map[string]any{"test_id": testID, "result": out.Result, "account_registered": out.AccountRegistered}
	if out.Result != "ok" {
		ev.Outcome = audit.OutcomeFailed
	}
	finish, cancel := clock.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := a.s.Audit.Append(finish, ev); err != nil {
		return out, err
	}
	current, err := store.GetCAProfile(ctx, a.s.DB.SQL(), id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && current != p) {
		return out, conflictf("the CA profile changed during the test. Refresh and test again")
	}
	return out, err
}
