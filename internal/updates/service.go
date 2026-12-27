package updates

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/fnv"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const CheckFailed = "update_check_failed"
const CheckLimited = "update_check_rate_limited"
const SignatureMissing = "update_signature_missing"
const SignatureInvalid = "update_signature_invalid"
const SignatureTrustUnavailable = "update_trust_unavailable"
const DevelopmentTrust = cause.UpdateDevelopmentTrust
const RequestLost = "update_request_unconfirmed"
const tokenPurpose = "platform-update-token"
const object = "platform_updates"

// AlertObject is the system object that alerts about platform updates name.
const AlertObject = object

var ErrUnavailable = errors.New("updates are not configured")
var ErrBusy = errors.New("an update is in progress or recovery is required")
var ErrStale = errors.New("the requested release does not match the current update state")
var ErrPolicyChanged = errors.New("the update policy changed. Refresh update status before saving")
var ErrDelivery = errors.New("external work has not finished")
var ErrWait = errors.New("wait until the release source cooldown ends")
var ErrDevelopmentTrust = errors.New("managed updates are unavailable under development trust")

// ErrPublicToken refuses a new read token for PublicRepository. Removing a
// token stored by an earlier installation (an empty token) stays allowed.
var ErrPublicToken = errors.New("the public release source is read without a token; only removing a stored token is allowed")

type Catalog interface {
	Latest(context.Context, string, vault.Secret) (*Candidate, error)
}

// Keep the signed evidence in SQLite without expanding the public Candidate
// response. Cached candidates from older versions decode with a missing proof.
type catalogCandidate struct {
	Candidate
	Signature    *Signature      `json:"publisher_signature,omitempty"`
	ReleaseNotes string          `json:"notes,omitempty"`
	Published    displayDate     `json:"published,omitzero"`
	History      *releaseHistory `json:"history,omitempty"`
}

func SignatureCause(err error) string {
	switch {
	case errors.Is(err, ErrUnsigned):
		return SignatureMissing
	case errors.Is(err, ErrSignature):
		return SignatureInvalid
	case errors.Is(err, ErrTrust):
		return SignatureTrustUnavailable
	default:
		return ""
	}
}

func signatureCause(code string) bool {
	return code == SignatureMissing || code == SignatureInvalid || code == SignatureTrustUnavailable
}

func trustBlocksManaged(code string) bool {
	return code == DevelopmentTrust || signatureCause(code)
}

type Service struct {
	DB                       *store.DB
	Audit                    *audit.Writer
	Clock                    clock.Clock
	Keys                     *keystore.Keystore
	Source                   Catalog
	Dir, Repository, Version string
	// PublicSource: Repository was chosen in the console and is not the one the
	// root-owned configuration names, so every request has to say so.
	PublicSource bool
	// TokenDir is the tmpfs runtime directory that carries the read token to root.
	TokenDir   string
	CanCheck   func(context.Context) error
	CanInstall func(context.Context) error
	mu         sync.Mutex
	// Policy edits can proceed during a slow catalog check. Requests take
	// both locks (mu first) to keep the selected token through handoff.
	policyMu sync.Mutex
}

type policy struct {
	daily                                      bool
	revision, checkRepository, tokenRepository string
	token, candidate, failure, request, action string
	checked, next, requested                   int64
	target, observed, resolution               string
	observedVersion                            string
	resolved                                   int64
}

func loadPolicy(ctx context.Context, q store.Querier) (p policy, err error) {
	err = q.QueryRowContext(ctx, `SELECT daily,policy_revision,check_repository,coalesce(token_id,''),coalesce((SELECT object_id FROM secrets WHERE id=token_id),''),candidate,checked_ms,next_ms,failure,
		request_id,request_action,request_ms,request_version,observed_request,request_resolution,request_installed_version,request_resolved_ms
		FROM platform_updates WHERE one=1`).Scan(&p.daily, &p.revision, &p.checkRepository, &p.token, &p.tokenRepository, &p.candidate, &p.checked, &p.next, &p.failure,
		&p.request, &p.action, &p.requested, &p.target, &p.observed, &p.resolution, &p.observedVersion, &p.resolved)
	return
}

// A source change invalidates catalog evidence, including the old cooldown.
// Keep request and root updater state so interrupted installations can recover.
func (s *Service) sourcePolicy(ctx context.Context, db store.Querier) (policy, error) {
	p, err := loadPolicy(ctx, db)
	if p.checkRepository != s.Repository {
		p.candidate, p.failure, p.checked, p.next = "", "", 0, 0
	}
	return p, err
}

// HoldView describes the root-owned hold. The console answers 503 except for
// health, update status and expiry warnings. ObserveHold reports prolonged holds.
type HoldView struct {
	Active        bool           `json:"active"`
	Since         time.Time      `json:"since,omitzero"`
	Effects       []string       `json:"effects"`
	LocalWarnings *LocalWarnings `json:"localWarnings,omitempty"`
}

// LocalWarnings counts open conditions, including alerts cleared from a personal inbox.
// No object identifiers or alert text travel with the update status. The names
// and dates have their own read (lifecycle.HeldExpiryWarnings).
type LocalWarnings struct {
	Expiring      int `json:"expiring"`
	LiveExpiring  int `json:"liveExpiring"`
	LiveStale     int `json:"liveStale"`
	WindowExpiry  int `json:"windowExpiry"`
	WindowInvalid int `json:"windowInvalid"`
}

// InstallBlock describes one outstanding operation, never its credentials or
// payload. The status endpoint only shows this information to administrators.
type InstallBlock struct {
	Reason string `json:"reason"`
	JobID  string `json:"jobId,omitempty"`
}

func (b *InstallBlock) Error() string { return b.Reason }
func (b *InstallBlock) Unwrap() error { return ErrDelivery }

type View struct {
	Status
	ReleaseNotes        string        `json:"releaseNotes,omitempty"`
	NotesTruncated      bool          `json:"releaseNotesTruncated,omitempty"`
	ReleasePublished    time.Time     `json:"releasePublishedAt,omitzero"`
	EarlierReleases     []ReleaseNote `json:"earlierReleases,omitempty"`
	NotesIncomplete     bool          `json:"releaseNotesIncomplete,omitempty"`
	CancellationPending bool          `json:"cancellationPending,omitempty"`
	ObservedVersion     string        `json:"observedVersion,omitempty"`
	Hold                HoldView      `json:"hold"`
	Repository          string        `json:"repository"`
	PolicyRevision      string        `json:"policyRevision"`
	Daily               bool          `json:"daily"`
	TokenConfigured     bool          `json:"tokenConfigured"`
	TokenSourceChanged  bool          `json:"tokenSourceChanged,omitempty"`
	// PublicSource says the repository is PublicRepository: checks and
	// preparation run anonymously and a stored token (TokenConfigured) is
	// neither used nor reported as belonging to another source.
	PublicSource        bool                 `json:"publicSource,omitempty"`
	LastCheck           time.Time            `json:"lastCheck,omitzero"`
	NextCheck           time.Time            `json:"nextCheck,omitzero"`
	CheckCause          string               `json:"checkCauseCode,omitempty"`
	DevelopmentTrust    bool                 `json:"developmentTrust,omitempty"`
	ReleaseVerification *ReleaseVerification `json:"releaseVerification,omitempty"`
	InstallBlocked      *InstallBlock        `json:"installBlocked,omitempty"`
	Actions             []string             `json:"actions"`
}

// A verified candidate without a publisher fingerprint relies on GitHub's
// release metadata. Absence of the whole object means no verified claim.
type ReleaseVerification struct {
	PublisherFingerprint string `json:"publisherFingerprint,omitempty"`
}

func (s *Service) View(ctx context.Context) (View, error) {
	p, root, err := s.snapshot(ctx)
	if err != nil {
		return View{}, err
	}
	v, err := s.view(p, root)
	if err != nil || s.Dir == "" {
		return v, err
	}
	load := LoadTrust
	if source, ok := s.Source.(*GitHub); ok {
		load = source.trust
	}
	trust, err := load()
	v.DevelopmentTrust = err == nil && trust.Development()
	if c := v.Candidate; err == nil && c != nil &&
		trust.VerifyMetadata(c.Identity(), c.Proof) == nil {
		v.ReleaseVerification = &ReleaseVerification{}
		if c.Proof != nil {
			v.ReleaseVerification.PublisherFingerprint = c.Proof.Key
		}
	}
	return v, nil
}

// recorded is the time of a stored value, and the zero time, which the view
// omits, when nothing was stored.
func recorded(ms int64) time.Time {
	if ms == 0 {
		return time.Time{}
	}
	return store.T(ms)
}

func (s *Service) view(p policy, root Status) (View, error) {
	public := IsPublicRepository(s.Repository)
	v := View{Status: Status{Installed: s.Version, State: Ready}, Repository: s.Repository, Daily: p.daily, TokenConfigured: p.token != "", TokenSourceChanged: !public && p.token != "" && p.tokenRepository != s.Repository, PublicSource: public, LastCheck: recorded(p.checked), NextCheck: recorded(p.next), CheckCause: p.failure, Actions: []string{}, Hold: HoldView{Effects: []string{}}}
	// Repository configuration can change across restarts without a policy save.
	revision := sha256.Sum256([]byte(s.Repository + "\x00" + p.revision))
	v.PolicyRevision = hex.EncodeToString(revision[:])
	if s.Dir == "" {
		return v, nil
	}
	v.Hold = s.holdView()
	// Every successful check schedules the next one. Older token edits
	// cleared both the schedule and the failure, leaving an ambiguous time.
	if p.checked != 0 && p.next != 0 && p.failure == "" {
		v.State = Current
	}
	var saved catalogCandidate
	if p.candidate != "" {
		if json.Unmarshal([]byte(p.candidate), &saved) != nil || !saved.Valid() {
			return v, errors.New("invalid recorded update candidate")
		}
		c := saved.Candidate
		c.Proof = saved.Signature
		if Newer(c.Version, s.Version) {
			checkCause := s.candidateTrustCause(&c)
			if checkCause == "" {
				v.Candidate, v.State = &c, Available
			} else {
				v.State, v.CheckCause = Ready, checkCause
			}
		}
	}
	switch {
	case rootInProgress(root):
		v.Status = root
	case p.request != "" && p.request != root.RequestID && p.resolution != failureChecked && !v.Hold.Active:
		v.RequestID = p.request
		switch {
		case p.resolution == InstalledOutside:
			v.State, v.ChangedAt = InstalledOutside, recorded(p.resolved)
			v.ObservedVersion = p.observedVersion
		case p.resolution == Unconfirmed:
			v.State, v.Cause, v.ChangedAt = Unconfirmed, RequestLost, recorded(p.resolved)
		case p.observed == p.request:
			v.RequestID = ""
		case p.action == "install":
			v.State = Installing
		default:
			v.State = Preparing
			v.CancellationPending = p.action == "cancel"
		}
	case root.State == Prepared || (root.State == Failed || root.State == Complete) &&
		(!v.LastCheck.After(root.ChangedAt) || p.failure != "") && !clearedFailure(p, root):
		if root.State != Prepared && p.checkRepository != s.Repository {
			root.Candidate = nil
		}
		if root.Candidate == nil {
			root.Candidate = v.Candidate
		}
		v.Status = root
	}
	// The root status can describe another release. Attach catalog text only
	// to the same asset, never to the updater protocol or signed evidence.
	if c := v.Candidate; c != nil && c.ReleaseID == saved.ReleaseID && c.AssetID == saved.AssetID && c.Identity() == saved.Identity() {
		v.ReleaseNotes, v.ReleasePublished = saved.ReleaseNotes, saved.Published.Time
		// Only the appended marker exceeds the byte limit, even when the
		// cut dropped an incomplete rune. This also covers older offers.
		v.NotesTruncated = len(saved.ReleaseNotes) > releaseNotesLimit
		// A manual installation can change the lower bound without a check.
		// Never infer skipped versions from gaps in release numbers.
		if h := saved.History; h != nil {
			v.NotesIncomplete = Newer(h.Omitted, s.Version) || h.Since != s.Version && !Newer(s.Version, h.Since)
			for _, note := range h.Earlier {
				if Newer(note.Version, s.Version) && Newer(c.Version, note.Version) {
					v.EarlierReleases = append(v.EarlierReleases, note)
				}
			}
		} else {
			v.NotesIncomplete = true
		}
	}
	if v.State == Installing || v.State == Preparing || v.State == Recovery {
		return v, nil
	}
	if v.State != Prepared && (trustBlocksManaged(v.CheckCause) || trustBlocksManaged(v.Cause)) {
		v.Candidate = nil
		v.ReleaseNotes, v.ReleasePublished, v.NotesTruncated = "", time.Time{}, false
		v.EarlierReleases, v.NotesIncomplete = nil, false
	}
	if s.Source != nil && !checkCoolingDown(p, s.Clock.Now()) && v.State != Prepared {
		v.Actions = append(v.Actions, "check")
	}
	if v.State == Unconfirmed && !v.Hold.Active {
		v.Actions = append(v.Actions, "dismiss")
	}
	if v.State == Prepared && s.Source != nil {
		if code := s.candidateTrustCause(v.Candidate); code != "" {
			v.Cause = code
		} else if p.checkRepository == s.Repository {
			v.Actions = append(v.Actions, "install")
		}
		v.Actions = append(v.Actions, "cancel")
	}
	if s.Source != nil && v.Candidate != nil && Newer(v.Candidate.Version, v.Installed) && mayPrepare(v.State) {
		v.Actions = append(v.Actions, "prepare")
	}
	return v, nil
}

func mayPrepare(state string) bool {
	return state == Available || state == Failed || state == InstalledOutside
}

func (s *Service) candidateTrustCause(c *Candidate) string {
	if verifier, ok := s.Source.(interface{ verifyCurrent(Candidate) error }); ok {
		if c == nil {
			return SignatureMissing
		}
		err := verifier.verifyCurrent(*c)
		if errors.Is(err, ErrDevelopmentTrust) {
			return DevelopmentTrust
		}
		return SignatureCause(err)
	}
	return ""
}

func (s *Service) holdView() HoldView {
	h := HoldView{Effects: []string{}}
	held, _ := Hold(s.Dir)
	if !held {
		return h
	}
	h.Active = true
	if st, err := os.Lstat(filepath.Join(s.Dir, HoldFile)); err == nil {
		h.Since = st.ModTime().UTC()
	}
	h.Effects = []string{"certificate renewals", "deliveries", "worker requests", "console requests (except health, update status and expiry warnings)"}
	// Notification sends stop with the rest, except where telling the operator
	// is the point: a step after the commit point that keeps failing, and a
	// hold that has lasted too long (see the gate in internal/app).
	if !ForwardRetryingNow(s.Dir) && !HoldStuckNow(s.Dir, s.Clock.Now()) {
		h.Effects = append(h.Effects, "notification sends")
	}
	return h
}

func (s *Service) audit(ctx context.Context, q *sql.Tx, actor, action string, d map[string]any) error {
	return s.Audit.AppendTx(ctx, q, audit.Event{Actor: actor, Action: "update." + action, ObjectType: "system", ObjectID: object, Detail: d})
}

func (s *Service) Policy(ctx context.Context, actor string, daily bool, token *vault.Secret, expected *string) error {
	if s.Source == nil {
		return ErrUnavailable
	}
	if token != nil && !token.IsZero() && IsPublicRepository(s.Repository) {
		return ErrPublicToken
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	p, root, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	v, err := s.view(p, root)
	if err != nil {
		return err
	}
	if expected != nil && *expected != v.PolicyRevision {
		return ErrPolicyChanged
	}
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if v.State == Preparing || v.State == Installing || v.State == Recovery || v.State == Prepared {
			return ErrBusy
		}
		// Compare the same snapshot used for the public revision and the old
		// token. A losing writer must never replace or delete a newer token.
		res, err := tx.ExecContext(ctx, `UPDATE platform_updates SET daily=?,policy_revision=? WHERE one=1 AND policy_revision=?`,
			daily, store.NewID("policy"), p.revision)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrPolicyChanged
		}
		if token != nil {
			if !ValidToken(*token) {
				return errors.New("invalid release read token format")
			}
			old := p.token
			p.token = ""
			if !token.IsZero() {
				p.token, err = s.Keys.Put(ctx, tx, s.Repository, tokenPurpose, *token)
				if err != nil {
					return err
				}
			}
			// Allow an immediate retry without changing the last check's outcome.
			if _, err = tx.ExecContext(ctx, `UPDATE platform_updates SET token_id=nullif(?,''), next_ms=0 WHERE one=1`, p.token); err != nil {
				return err
			}
			if old != "" {
				if _, err = tx.ExecContext(ctx, `DELETE FROM secrets WHERE id=?`, old); err != nil {
					return err
				}
			}
		}
		return s.audit(ctx, tx, actor, "policy", map[string]any{"daily": daily, "token_configured": p.token != ""})
	})
}

// token is the read token for checks and preparation. The public repository
// is read anonymously, so a token stored by an earlier installation is never
// loaded for it; it stays stored until removed through Policy.
func (s *Service) token(ctx context.Context, p policy) (vault.Secret, error) {
	if p.token == "" || IsPublicRepository(s.Repository) {
		return vault.Secret{}, nil
	}
	return s.Keys.Get(ctx, s.DB.SQL(), p.token, s.Repository, tokenPurpose)
}

func checkCoolingDown(p policy, now time.Time) bool {
	return p.failure != "" && p.failure != DevelopmentTrust && now.Before(store.T(p.next))
}

func (s *Service) Check(ctx context.Context, actor string, daily bool) error {
	if s.Source == nil {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, root, err := s.snapshot(ctx)
	if err != nil {
		return err
	}
	now := s.Clock.Now()
	if daily && (!p.daily || now.Before(store.T(p.next))) {
		return nil
	}
	if checkCoolingDown(p, now) {
		return ErrWait
	}
	v, err := s.view(p, root)
	if err != nil {
		return err
	}
	if v.State == Installing || v.State == Preparing || v.State == Prepared || v.State == Recovery {
		return ErrBusy
	}
	if err = s.CanCheck(ctx); err != nil {
		return err
	}
	if err = s.Audit.Append(ctx, audit.Event{Actor: actor, Action: "update.check_intent", ObjectType: "system", ObjectID: object}); err != nil {
		return err
	}
	token, err := s.token(ctx, p)
	var candidate *Candidate
	if err == nil {
		check, done := clock.WithTimeout(ctx, 45*time.Second)
		candidate, err = s.Source.Latest(check, s.Version, token)
		done()
		token.Zero()
	}
	ended := s.Clock.Now()
	// Stable per-instance jitter disperses installations without a timer per request.
	instance, _, _ := store.GetInstance(ctx, s.DB.SQL())
	jitter := fnv.New32a()
	_, _ = jitter.Write([]byte(instance))
	next := ended.Add(24*time.Hour + time.Duration(jitter.Sum32()%1800)*time.Second)
	code := ""
	var rate RateLimit
	var signatureFailure releaseSignatureFailure
	if errors.Is(err, ErrDevelopmentTrust) {
		code = DevelopmentTrust
	} else if err != nil {
		code, next = CheckFailed, ended.Add(15*time.Minute)
		if errors.As(err, &rate) {
			code, next = CheckLimited, ended.Add(rate.Wait)
		} else if rejected := SignatureCause(err); rejected != "" {
			code = rejected
			_ = errors.As(err, &signatureFailure)
		}
	}
	detached, done := clock.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer done()
	err = s.DB.Tx(detached, func(tx *sql.Tx) error {
		// Claim the result before changing any candidate, request or alert.
		res, err := tx.ExecContext(detached, `UPDATE platform_updates SET checked_ms=?, next_ms=?, failure=?,
			candidate=CASE WHEN check_repository=? THEN candidate ELSE '' END, check_repository=?
			WHERE one=1 AND policy_revision=?`, store.Ms(ended), store.Ms(next), code, s.Repository, s.Repository, p.revision)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrStale
		}
		if code == "" {
			raw := ""
			if candidate != nil {
				if !candidate.Valid() {
					return ErrRelease
				}
				history := candidate.history
				if history == nil {
					// Distinguish an empty interval from a legacy offer without history.
					history = &releaseHistory{Since: s.Version}
				}
				b, _ := json.Marshal(catalogCandidate{Candidate: *candidate, Signature: candidate.Proof,
					ReleaseNotes: releaseNotes(candidate.Notes), Published: displayDate{candidate.Published}, History: history})
				raw = string(b)
			}
			if _, e := tx.ExecContext(detached, `UPDATE platform_updates SET candidate=? WHERE one=1`, raw); e != nil {
				return e
			}
			if candidate == nil {
				if e := s.clearAfterCheck(detached, tx, actor, v, root); e != nil {
					return e
				}
			}
			if candidate != nil {
				if e := s.closeSignatureAlerts(detached, tx, *candidate); e != nil {
					return e
				}
			}
			if e := s.Audit.CloseAlert(detached, tx, "system", object, CheckFailed); e != nil {
				return e
			}
		} else if trustBlocksManaged(code) {
			if _, e := tx.ExecContext(detached, `UPDATE platform_updates SET candidate='' WHERE one=1`); e != nil {
				return e
			}
			if signatureCause(code) {
				if e := s.signatureAlert(detached, tx, signatureFailure.candidate, code); e != nil {
					return e
				}
			}
		} else if p.failure != CheckFailed && p.failure != CheckLimited {
			if e := s.Audit.RaiseAlert(detached, tx, "system", object, CheckFailed, cause.Sentence(cause.Cause{Code: code}, false)); e != nil {
				return e
			}
		}
		return s.audit(detached, tx, actor, "check_result", map[string]any{"cause": code})
	})
	if errors.Is(err, ErrStale) {
		// The check transaction was rolled back. Close the intent without
		// changing the current request or the check schedule.
		return errors.Join(err, s.Audit.Append(detached, audit.Event{
			Actor: actor, Action: "update.check_result", ObjectType: "system", ObjectID: object,
			Outcome: audit.OutcomeFailed, Detail: map[string]any{"cause": "update_check_conflict"},
		}))
	}
	return err
}

// CheckRequest says why Request would refuse, without asking the updater for
// anything.
func (s *Service) CheckRequest(ctx context.Context, action, version string, releaseID int64) error {
	if s.Source == nil {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.mayRequest(ctx, action, version, releaseID)
	return err
}

// mayRequest is called with mu held.
func (s *Service) mayRequest(ctx context.Context, action, version string, releaseID int64) (policy, error) {
	p, root, err := s.snapshot(ctx)
	if err != nil {
		return p, err
	}
	v, err := s.view(p, root)
	if err != nil {
		return p, err
	}
	if v.State == Installing || v.State == Preparing || v.State == Recovery {
		return p, ErrBusy
	}
	if err := s.CanCheck(ctx); err != nil {
		return p, err
	}
	if v.Candidate == nil || v.Candidate.Version != version || v.Candidate.ReleaseID != releaseID || !Newer(version, v.Installed) {
		return p, ErrStale
	}
	switch action {
	case "prepare":
		if !mayPrepare(v.State) {
			return p, ErrStale
		}
	case "install", "cancel":
		if v.State != Prepared {
			return p, ErrStale
		}
		if action == "install" {
			if p.checkRepository != s.Repository || trustBlocksManaged(v.Cause) {
				return p, ErrStale
			}
			return p, s.CanInstall(ctx)
		}
	default:
		return p, ErrStale
	}
	return p, nil
}

func (s *Service) Request(ctx context.Context, actor, action, version string, releaseID int64) error {
	if s.Source == nil {
		return ErrUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	p, err := s.mayRequest(ctx, action, version, releaseID)
	if err != nil {
		return err
	}
	r := Request{ID: store.NewID("update"), Action: action, Version: version, ReleaseID: releaseID, PublicSource: s.PublicSource}
	if action == "prepare" {
		r.Token, err = s.token(ctx, p)
		if err != nil {
			return err
		}
		defer r.Token.Zero()
	}
	if err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if action == "install" {
			if err := approval.CheckConfirmation(ctx, tx); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, `UPDATE platform_updates SET request_id=?,request_action=?,request_ms=?,request_version=?,
			request_resolution='',request_installed_version='',request_resolved_ms=0 WHERE one=1`, r.ID, r.Action, store.Ms(s.Clock.Now()), r.Version); err != nil {
			return err
		}
		detail := map[string]any{"request_id": r.ID, "version": r.Version, "release_id": r.ReleaseID}
		approval.ConfirmationDetail(ctx, detail)
		return s.audit(ctx, tx, actor, action+"_requested", detail)
	}); err != nil {
		return err
	}
	if s.TokenDir == Runtime && !r.Token.IsZero() {
		if err = EnsureRuntime(s.TokenDir); err != nil {
			return cause.With(errors.New("the update token could not be handed over safely"), RequestLost, nil)
		}
	}
	if err := Queue(filepath.Join(s.Dir, Inbox), s.TokenDir, r); err != nil {
		return cause.With(errors.New("submission was not confirmed; inspect update status before retrying"), RequestLost, nil)
	}
	return nil
}
