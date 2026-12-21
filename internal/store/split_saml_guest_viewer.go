package store

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// SplitSAMLGuestViewerProof holds independent pins, NOT authorization. Platform
// is the original handoff, Receipt its verified platform successor. BeforeHash
// precedes the staged cell head. Only the caller can verify the receipt hash
// and time on the platform, including ordering before the viewer event.
// Created is fixed at store precision; refresh Now from the clock for each
// observation. Pass audit.CheckSnapshot directly
// (audit imports store); never accept a verifier or pins from a request.
type SplitSAMLGuestViewerProof struct {
	Created, Now             time.Time                                           `json:"-"`
	Generation               int                                                 `json:"-"`
	PlatformSeq, StagedSeq   int64                                               `json:"-"`
	PlatformHash, StagedHash string                                              `json:"-"`
	BeforeHash               string                                              `json:"-"`
	ReceiptSeq               int64                                               `json:"-"`
	ReceiptHash              string                                              `json:"-"`
	CheckSnapshot            func(context.Context, *sql.Tx, int64, string) error `json:"-"`
}

func (p SplitSAMLGuestViewerProof) valid(b SplitCellDirectoryBinding, source string) bool {
	if b.UserRole != "viewer" || p.CheckSnapshot == nil || p.Generation < 1 || p.Now.Before(p.Created) ||
		p.PlatformSeq < 1 || p.ReceiptSeq <= p.PlatformSeq || p.ReceiptSeq-1 != p.PlatformSeq || p.StagedSeq < 2 {
		return false
	}
	b.UserRole = ""
	return b.samlGuestIdentity(source, p.Created) && distinctGuestHashes(p.PlatformHash, p.ReceiptHash, p.BeforeHash, p.StagedHash)
}

func distinctGuestHashes(hashes ...string) bool {
	seen := make(map[string]bool)
	for _, h := range hashes {
		if len(h) != 64 || strings.Trim(h, "0123456789abcdef") != "" || strings.Trim(h, "0") == "" || seen[h] {
			return false
		}
		seen[h] = true
	}
	return true
}

// Re-observe the projection and writer guards after observers as well as
// before the transition. Never use a prior lookup or a query-only snapshot.
func (b SplitCellDirectoryBinding) guestWriterState(ctx context.Context, tx *sql.Tx, source string, want SplitCellDirectoryProjection) bool {
	if !splitSAMLMode(ctx, tx, false) {
		return false
	}
	b.UserRole = ""
	got, err := LookupSplitCellDirectory(ctx, tx, b, source)
	plan, ok := SplitTablePlan("mcp_tokens")
	return err == nil && got == want && ok && plan == SplitKeepTenant &&
		inactiveCheck(ctx, tx, cellMCPSchema) && inactiveCheck(ctx, tx, cellDisableSchema) && splitUserTriggers(ctx, tx)
}

func (b SplitCellDirectoryBinding) guestProjectionClean(ctx context.Context, tx *sql.Tx, created time.Time) bool {
	return samlGuestLayout(ctx, tx) && b.samlGuestClean(ctx, tx, created)
}

// ApplySplitSAMLGuestViewer only consumes the exact disabled first projection.
// Before calling, App/Authn must verify a NEW signed exchange, current viewer
// assignment, identity and platform receipt, no pending work, the actual files,
// schema and generation. Keep admission and writes fenced through fresh readback.
// Save total_changes() before this first mutation in the immediate cell writer.
// Append the direct directory.saml_guest_viewer successor, then run
// CheckSplitSAMLGuestViewerWriter in this same Tx; roll back on any error.
// Never commit this step alone or retry an unknown commit.
func ApplySplitSAMLGuestViewer(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, p SplitSAMLGuestViewerProof) error {
	staged := SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, Disabled: true, UserRole: RequestOnlyRole}
	if ctx == nil || ctx.Err() != nil || tx == nil || !p.valid(b, directorySource) ||
		!b.guestWriterState(ctx, tx, directorySource, staged) || !b.guestProjectionClean(ctx, tx, p.Created) {
		return ErrConflict
	}
	var before int64
	if tx.QueryRowContext(ctx, `SELECT total_changes()`).Scan(&before) != nil ||
		!p.cellAudit(ctx, tx, b, p.StagedSeq, p.StagedHash) || !inactiveCheck(ctx, tx, `SELECT total_changes()=?`, before) {
		return ErrConflict
	}
	// Both encodings have base role viewer. Never take a role from the row
	// or turn on a requester by changing disabled alone.
	result, err := tx.ExecContext(ctx, `UPDATE OR ABORT main.users SET disabled=0,request_only=0
		WHERE id COLLATE BINARY=? AND idp_tenant COLLATE BINARY=? AND idp_subject COLLATE BINARY=? AND created_ms=?
		AND role COLLATE BINARY='viewer' AND disabled=1 AND request_only=1 AND team_only=0 AND retired=0`,
		b.UserID, b.IDPTenant, b.IDPSubject, Ms(p.Created))
	if platformChange(result, err) != nil || !inactiveCheck(ctx, tx, `SELECT total_changes()-?=1`, before) {
		return ErrConflict
	}
	want := SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole}
	b.UserRole = ""
	if got, err := LookupSplitCellDirectory(ctx, tx, b, directorySource); err != nil || got != want || !b.samlGuestClean(ctx, tx, p.Created) {
		return ErrConflict
	}
	return nil
}

// CheckSplitSAMLGuestViewerWriter is the last local check in the SAME immediate
// writer after AppendTx and all its observers. Supply total_changes() from just
// before ApplySplitSAMLGuestViewer, the post-append head and a refreshed Now.
// Only the user update and audit insert may have changed rows. Roll back on
// error; after commit still run CheckSplitSAMLGuestViewer on a fresh reader.
func CheckSplitSAMLGuestViewerWriter(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, p SplitSAMLGuestViewerProof, viewerSeq int64, viewerHash string, before int64) error {
	if before < 0 || !p.viewerBound(ctx, tx, b, directorySource, viewerSeq, viewerHash) ||
		!b.guestWriterState(ctx, tx, directorySource, SplitCellDirectoryProjection{State: SplitCellDirectoryPresent, UserRole: b.UserRole}) ||
		!p.viewerEvidence(ctx, tx, b, viewerSeq, viewerHash) || !inactiveCheck(ctx, tx, `SELECT total_changes()-?=2`, before) {
		return ErrConflict
	}
	return nil
}

func (p SplitSAMLGuestViewerProof) viewerBound(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, source string, seq int64, hash string) bool {
	return ctx != nil && ctx.Err() == nil && tx != nil && p.valid(b, source) && seq > p.StagedSeq && seq-1 == p.StagedSeq &&
		distinctGuestHashes(hash, p.PlatformHash, p.ReceiptHash, p.BeforeHash, p.StagedHash)
}

func (p SplitSAMLGuestViewerProof) viewerEvidence(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, seq int64, hash string) bool {
	return b.guestProjectionClean(ctx, tx, p.Created) && p.cellAudit(ctx, tx, b, seq, hash)
}

// CheckSplitSAMLGuestViewer requires a newly opened query-only cell snapshot
// and the independently retained post-append head. Neither an old snapshot nor
// a matching cell proves current platform authorization or permits admission.
func CheckSplitSAMLGuestViewer(ctx context.Context, tx *sql.Tx, b SplitCellDirectoryBinding, directorySource string, p SplitSAMLGuestViewerProof, viewerSeq int64, viewerHash string) error {
	if !p.viewerBound(ctx, tx, b, directorySource, viewerSeq, viewerHash) ||
		checkCellDirectoryCleared(ctx, tx, b, directorySource, false) != nil || !p.viewerEvidence(ctx, tx, b, viewerSeq, viewerHash) {
		return ErrConflict
	}
	return nil
}
