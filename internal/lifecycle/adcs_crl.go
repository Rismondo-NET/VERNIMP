package lifecycle

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/windowscrl"
)

const (
	adcsListKind = "read_adcs_crl"
	listUnknown  = cause.ADCSListUnknown
	changedList  = "The list changed since it was shown. Look at it again."
	endedList    = "The certificate of this CA key has expired or is no longer trusted. Check the trust anchors of the CA."
)

// All counts and pages span the whole profile, even across a key rollover.
type ADCSRevocationList struct {
	Automatic bool `json:"automatic"`
	ADCSListSource
	OtherSources []ADCSListSource `json:"otherSources,omitempty"`
	windowscrl.Page
}
type ADCSListSource struct {
	Key          string       `json:"key,omitempty"`
	State        string       `json:"state"`
	Enabled      bool         `json:"enabled"`
	KeyOff       bool         `json:"keyOff,omitempty"`
	Address      string       `json:"address,omitempty"`
	Certificate  string       `json:"certificateAddress,omitempty"`
	Uploaded     bool         `json:"uploaded,omitempty"`
	Digest       string       `json:"digest,omitempty"`
	Review       string       `json:"review,omitempty"`
	NeedsReview  bool         `json:"needsReview,omitempty"`
	Signer       string       `json:"signer,omitempty"`
	Base         string       `json:"base,omitempty"`
	Delta        string       `json:"delta,omitempty"`
	Unread       []string     `json:"unread,omitempty"`
	Problem      string       `json:"problem,omitempty"`
	Number       string       `json:"number,omitempty"`
	BaseNumber   string       `json:"baseNumber,omitempty"`
	DeltaMissing bool         `json:"deltaMissing,omitempty"`
	Read         *time.Time   `json:"read,omitempty"`
	Published    *time.Time   `json:"published,omitempty"`
	NextUpdate   *time.Time   `json:"nextUpdate,omitempty"`
	NextRead     *time.Time   `json:"nextRead,omitempty"`
	UnknownSince *time.Time   `json:"unknownSince,omitempty"`
	FailedSince  *time.Time   `json:"failedSince,omitempty"`
	Lower        *lowerReview `json:"lower,omitempty"`
}
type lowerReview struct {
	Kind     string `json:"kind"`
	Previous string `json:"previous"`
	Number   string `json:"number"`
	Digest   string `json:"digest"`
	Review   string `json:"review"`
}

// listSource describes one key. Without a saved row the checks of the CA decide
// what comes next.
func listSource(src windowscrl.Source, s windowscrl.Status, on bool, now time.Time) ADCSListSource {
	src = src.For(s)
	saved := s.Key != ""
	if !saved {
		s.Enabled, s.BaseReview = on, src.BaseReview
	}
	out := ADCSListSource{Key: src.Key, State: s.State(now), Enabled: s.Enabled, KeyOff: s.KeyOff, Address: s.Address, Certificate: src.Certificate, Uploaded: s.Uploaded,
		Base: src.Base, Delta: src.Delta, Unread: src.Unread, NeedsReview: src.NeedsReview(), Problem: s.Problem}
	if src.Signer != nil {
		out.Signer = pki.Fingerprint(src.Signer)
	} else if !saved {
		out.State = windowscrl.StateNoCertificate
	}
	if out.Problem == "" {
		out.Problem = src.Problem
	}
	if out.NeedsReview {
		out.Review = src.Review
	}
	if s.Enabled && s.BaseReview != "" && saved {
		out.NextRead = &s.Due
	}
	if !s.Read.IsZero() {
		out.Number, out.BaseNumber = s.Checkpoint.Base.Number, s.Checkpoint.Base.Number
		out.Digest = s.Checkpoint.Base.Digest
		out.Read, out.Published, out.NextUpdate = &s.Read, &s.Published, &s.Expires
		if !s.Delta.IsZero() && now.Before(s.DeltaExpires) {
			out.Number, out.Published, out.NextUpdate = s.Checkpoint.Delta.Number, &s.Delta, &s.DeltaExpires
		} else {
			out.DeltaMissing = len(s.Freshest) > 0
		}
	}
	if at := s.UnknownAt(now); !at.IsZero() && (s.Enabled || !s.Read.IsZero()) {
		out.UnknownSince = &at
	}
	if !s.Failed.IsZero() {
		out.FailedSince = &s.Failed
	}
	if s.Lower != nil && s.Enabled {
		prev := s.Checkpoint.Base.Number
		if s.Lower.Kind == "delta" {
			prev = s.Checkpoint.Delta.Number
		}
		out.Lower = &lowerReview{s.Lower.Kind, prev, s.Lower.Number, s.Lower.Digest, s.LowerReview()}
	}
	return out
}

func (a Acting) ADCSRevocationList(ctx context.Context, id string, offset int) (ADCSRevocationList, error) {
	var out ADCSRevocationList
	if err := a.allow(authz.Manage); err != nil {
		return out, err
	}
	s := a.s
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		ca, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		now := s.Clock.Now()
		sources, err := windowscrl.Discover(ctx, tx, ca, now)
		if err != nil {
			return err
		}
		if out.Automatic, _, err = windowscrl.Checks(ctx, tx, id); err != nil {
			return err
		}
		states, err := windowscrl.Load(ctx, tx, id, now)
		if err != nil {
			return err
		}
		for i, src := range sources {
			row := listSource(src, states[src.Key], out.Automatic, now)
			delete(states, src.Key)
			if i == 0 {
				out.ADCSListSource = row
			} else {
				out.OtherSources = append(out.OtherSources, row)
			}
		}
		// Even when trust or the last issued version disappeared, a key whose
		// certificates are still valid stays visible.
		for _, key := range slices.Sorted(maps.Keys(states)) {
			if state := states[key]; state.Live || len(sources) == 1 && sources[0].Key == "" {
				out.OtherSources = append(out.OtherSources, listSource(windowscrl.Source{Key: key, Problem: endedList}, state, out.Automatic, now))
			}
		}
		out.Page, err = windowscrl.Versions(ctx, tx, id, now, "", offset)
		return err
	})
	return out, err
}

// ADCSListChange is one action. Enabled alone is the switch of the CA, and with
// Key it turns a single key on again that was off before the switch existed.
// Address is the administrator's own address, empty for that in the certificate.
// Review allows the delta address on another server that was shown.
type ADCSListChange struct {
	Enabled                  *bool
	Key, Review, AcceptLower string
	Address                  *string
	ReadNow                  bool
}

func (c ADCSListChange) valid() bool {
	actions := 0
	for _, asked := range []bool{c.Enabled != nil, c.Review != "", c.AcceptLower != "", c.Address != nil, c.ReadNow} {
		if asked {
			actions++
		}
	}
	return actions == 1 && (c.Key != "" || c.Enabled != nil) && (c.Key == "" || c.Enabled == nil || *c.Enabled)
}

// ownListAddress checks what somebody typed. Whether a server name leads to an
// allowed address only the read can tell, a literal address is refused at once.
func (s *Service) ownListAddress(typed, environment string) (string, error) {
	typed = strings.TrimSpace(typed)
	if typed == "" {
		return "", nil
	}
	addr, err := windowscrl.OwnAddress(typed)
	if err != nil {
		return "", invalid("%s", err)
	}
	u, err := url.Parse(addr)
	if err != nil {
		return "", invalid("%s", err)
	}
	literal, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return addr, nil
	}
	switch err := s.Environments.DevicePolicy(environment, false).Check(u.Hostname(), literal); {
	case errors.Is(err, netguard.ErrTenantNetwork):
		return "", invalid("This tenant may not connect to %s. Ask a platform administrator to add its network to the tenant.", literal)
	case errors.Is(err, netguard.ErrBlockedAddress):
		return "", invalid("This server never connects to %s. Enter the address of the web server that publishes the list.", literal)
	case err != nil:
		return "", invalid("This server may not connect to %s. Allow its network under Settings, Device addresses, then save again.", literal)
	}
	return addr, nil
}

func (a Acting) SetADCSRevocationList(ctx context.Context, id string, in ADCSListChange) error {
	if err := a.allow(authz.Manage); err != nil {
		return err
	}
	if !in.valid() {
		return invalid("send one change at a time")
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		ca, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		if ca.Source != store.CASourceADCS || !ca.Retired.IsZero() {
			return store.ErrNotFound
		}
		off := in.Enabled != nil && !*in.Enabled
		if !off {
			if err := s.checkRestoreIn(ctx, tx); err != nil {
				return err
			}
		}
		now := s.Clock.Now()
		event := audit.Event{Actor: a.who.ID, Action: "ca_profile.revocation_list", ObjectType: "ca_profile", ObjectID: id, Detail: map[string]any{}}
		if in.Key != "" {
			event.Detail["signer"] = in.Key
			err = s.changeADCSList(ctx, tx, ca, in, now, &event)
		} else {
			on, _, checkErr := windowscrl.Checks(ctx, tx, id)
			if checkErr != nil || on == *in.Enabled {
				return checkErr
			}
			event.Detail["enabled"] = *in.Enabled
			err = s.switchADCSLists(ctx, tx, ca, *in.Enabled, now)
		}
		if err != nil {
			return err
		}
		if err := s.Audit.AppendTx(ctx, tx, event); err != nil {
			return err
		}
		if err := s.syncListWarning(ctx, tx, id); err != nil {
			return err
		}
		return s.syncListUse(ctx, tx)
	})
}

// switchADCSLists is the switch of the CA. Off only stops reading: the last
// signed result counts until it expires.
func (s *Service) switchADCSLists(ctx context.Context, tx *sql.Tx, ca store.CAProfile, on bool, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `UPDATE adcs_profiles SET crl_checks=? WHERE ca_profile_id=?`, on, ca.ID); err != nil {
		return err
	}
	if !on {
		_, err := tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET problem='',failed_ms=NULL,lower_candidate='null',accepted_lower='null' WHERE ca_profile_id=?`, ca.ID)
		return err
	}
	if _, err := s.followADCSLists(ctx, tx, ca, now); err != nil {
		return err
	}
	// A new ticket each, so that a read from before the switch is ignored.
	_, err := tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET enabled=1,chosen=1,due_ms=?,ticket=?||'_'||signer WHERE ca_profile_id=?`, store.Ms(now), store.NewID("crl"), ca.ID)
	return err
}

func (s *Service) changeADCSList(ctx context.Context, tx *sql.Tx, ca store.CAProfile, in ADCSListChange, now time.Time, event *audit.Event) error {
	sources, err := s.followADCSLists(ctx, tx, ca, now)
	if err != nil {
		return err
	}
	states, err := windowscrl.Load(ctx, tx, ca.ID, now)
	if err != nil {
		return err
	}
	st, ok := states[in.Key]
	at := slices.IndexFunc(sources, func(src windowscrl.Source) bool { return src.Key == in.Key })
	if !ok || at < 0 {
		return conflictf("%s", changedList)
	}
	src := sources[at].For(st)
	ticket := store.NewID("crl")
	switch {
	case in.Enabled != nil:
		if on, _, err := windowscrl.Checks(ctx, tx, ca.ID); err != nil || !on || !st.KeyOff {
			return errors.Join(err, conflictf("%s", changedList))
		}
		event.Detail["enabled"] = true
		_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET enabled=1,chosen=1,due_ms=?,ticket=? WHERE ca_profile_id=? AND signer=?`, store.Ms(now), ticket, ca.ID, in.Key)
	case in.ReadNow:
		if !st.Enabled || src.Base == "" {
			return conflictf("%s", changedList)
		}
		event.Action += ".read_now"
		// Keep the existing ticket. A queued or in-flight read suffices.
		_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET due_ms=? WHERE ca_profile_id=? AND signer=?`, store.Ms(now), ca.ID, in.Key)
	case in.AcceptLower != "":
		if !st.Enabled || st.LowerReview() != in.AcceptLower {
			return conflictf("Review the lower number again before accepting it.")
		}
		event.Action += ".accept_lower"
		event.Detail["previous"] = st.Checkpoint
		event.Detail["accepted"] = st.Lower
		_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET due_ms=?,ticket=?,accepted_lower=lower_candidate,lower_candidate='null'
             WHERE ca_profile_id=? AND signer=?`, store.Ms(now), ticket, ca.ID, in.Key)
	case in.Review != "":
		if !src.NeedsReview() || src.Review != in.Review {
			return conflictf("%s", changedList)
		}
		event.Action += ".delta_address"
		event.Detail["address"] = src.Delta
		_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET review=?,chosen=1,due_ms=?,ticket=? WHERE ca_profile_id=? AND signer=?`, src.Review, store.Ms(now), ticket, ca.ID, in.Key)
	default:
		address, err := s.ownListAddress(*in.Address, ca.Environment)
		if err != nil {
			return err
		}
		event.Action += ".address"
		event.Detail["previous"], event.Detail["address"] = st.Address, address
		st.Address = address
		// The numbers and the permanent proofs stay: they belong to the key.
		next := sources[at].For(st)
		if next.BaseReview != st.BaseReview {
			st.Freshest, st.Review = nil, next.BaseReview
		}
		_, err = tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET address=?,chosen=1,base_review=?,review=?,freshest=?,problem='',failed_ms=NULL,
             lower_candidate='null',accepted_lower='null',due_ms=?,ticket=? WHERE ca_profile_id=? AND signer=?`,
			address, next.BaseReview, st.Review, store.JSONString(append([]string{}, st.Freshest...)), store.Ms(now), ticket, ca.ID, in.Key)
		return err
	}
	return err
}

// followADCSLists gives every key found in an issued certificate a row, and
// moves a row to a new address in a newer certificate or to changed trust
// anchors. The certificates were verified by Discover.
func (s *Service) followADCSLists(ctx context.Context, tx *sql.Tx, ca store.CAProfile, now time.Time) ([]windowscrl.Source, error) {
	sources, err := windowscrl.Discover(ctx, tx, ca, now)
	if err != nil {
		return nil, err
	}
	states, err := windowscrl.Load(ctx, tx, ca.ID, now)
	if err != nil {
		return nil, err
	}
	for _, src := range sources {
		if src.Key == "" {
			continue
		}
		st, ok := states[src.Key]
		delete(states, src.Key)
		src = src.For(st)
		if !ok {
			if _, err := tx.ExecContext(ctx, `INSERT INTO adcs_revocation_lists(ca_profile_id,signer,base_review,review,enabled,ticket,due_ms,started_ms) VALUES(?,?,?,?,1,?,?,?)`,
				ca.ID, src.Key, src.BaseReview, src.BaseReview, store.NewID("crl"), store.Ms(now), store.Ms(now)); err != nil {
				return nil, err
			}
			continue
		}
		if src.BaseReview == st.BaseReview {
			continue
		}
		// Without an address there is nothing to read, and so no failure.
		if _, err := tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET base_review=?1,review=?1,freshest='[]',lower_candidate='null',accepted_lower='null',
			due_ms=?2,ticket=?3,problem=CASE WHEN ?1='' THEN '' ELSE problem END,failed_ms=CASE WHEN ?1='' THEN NULL ELSE failed_ms END
			WHERE ca_profile_id=?4 AND signer=?5`, src.BaseReview, store.Ms(now), store.NewID("crl"), ca.ID, src.Key); err != nil {
			return nil, err
		}
	}
	for key, st := range states {
		if st.BaseReview == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET base_review='',review='',freshest='[]',lower_candidate='null',accepted_lower='null',
			ticket=?,problem=?,failed_ms=COALESCE(failed_ms,?) WHERE ca_profile_id=? AND signer=?`, store.NewID("crl"), endedList, store.Ms(now), ca.ID, key); err != nil {
			return nil, err
		}
	}
	mark, err := windowscrl.Mark(ctx, tx, ca)
	if err != nil {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `UPDATE adcs_profiles SET crl_seen=? WHERE ca_profile_id=?`, mark, ca.ID)
	return sources, err
}

// ADCSListUpload is a full list with its optional delta, as chosen by an
// administrator. AcceptLower confirms the exact older contents of an earlier try.
type ADCSListUpload struct {
	Full, Delta []byte
	AcceptLower string
}

type ADCSListUploaded struct {
	Key         string    `json:"key"`
	Number      string    `json:"number"`
	DeltaNumber string    `json:"deltaNumber,omitempty"`
	NextUpdate  time.Time `json:"nextUpdate"`
}

// UploadADCSRevocationList takes lists from a file, for a CA whose address
// cannot be reached or is missing. It neither needs the automatic checks nor
// turns them on.
func (a Acting) UploadADCSRevocationList(ctx context.Context, id string, in ADCSListUpload) (ADCSListUploaded, error) {
	if err := a.allow(authz.Manage); err != nil {
		return ADCSListUploaded{}, err
	}
	// Big lists are verified outside the transaction. If a read finished or an
	// administrator changed something meanwhile, they are verified again.
	for range 3 {
		checked, err := a.s.checkListUpload(ctx, id, in)
		if err != nil {
			return ADCSListUploaded{}, err
		}
		if out, saved, err := a.s.saveListUpload(ctx, a.who.ID, id, checked); err != nil || saved {
			return out, err
		}
	}
	return ADCSListUploaded{}, conflictf("The list of this CA changed several times during the check. Upload the file again.")
}

type listUpload struct {
	src    windowscrl.Source
	snap   *windowscrl.Snapshot
	ticket string // of the state that the files were compared with
	lower  bool
}

func (s *Service) checkListUpload(ctx context.Context, id string, in ADCSListUpload) (listUpload, error) {
	var out listUpload
	if err := s.checkRestore(ctx); err != nil {
		return out, err
	}
	now := s.Clock.Now()
	ca, err := store.GetCAProfile(ctx, s.DB.SQL(), id)
	if err != nil {
		return out, err
	}
	sources, err := windowscrl.Discover(ctx, s.DB.SQL(), ca, now)
	if err != nil {
		return out, err
	}
	if len(sources) == 1 && sources[0].Key == "" {
		return out, conflictf("%s", sources[0].Problem)
	}
	states, err := windowscrl.Load(ctx, s.DB.SQL(), id, now)
	if err != nil {
		return out, err
	}
	out.lower = in.AcceptLower != ""
	out.src, out.snap, err = windowscrl.Upload(ctx, sources, states, now, in.Full, in.Delta, in.AcceptLower)
	out.ticket = states[out.src.Key].Ticket
	return out, err
}

// saveListUpload reports saved as false if the saved state is no longer the one
// that the files were compared with.
func (s *Service) saveListUpload(ctx context.Context, actor, id string, up listUpload) (out ADCSListUploaded, saved bool, err error) {
	src, snap := up.src, up.snap
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := s.checkRestoreIn(ctx, tx); err != nil {
			return err
		}
		now := s.Clock.Now()
		ca, err := store.GetCAProfile(ctx, tx, id)
		if err != nil {
			return err
		}
		before, err := windowscrl.Load(ctx, tx, id, now)
		if err != nil {
			return err
		}
		sources, err := windowscrl.Discover(ctx, tx, ca, now)
		if err != nil {
			return err
		}
		at := slices.IndexFunc(sources, src.Same)
		if at < 0 || before[src.Key].Ticket != up.ticket || !now.Before(snap.BaseExpires) || snap.HasDelta && !now.Before(snap.NextUpdate) {
			return nil
		}
		if _, err := s.followADCSLists(ctx, tx, ca, now); err != nil {
			return err
		}
		states, err := windowscrl.Load(ctx, tx, id, now)
		if err != nil {
			return err
		}
		st := states[src.Key]
		previous := st.Checkpoint
		if err := takeList(ctx, tx, id, sources[at], &st, snap, now); err != nil {
			return err
		}
		st.Uploaded, st.Failed = true, time.Time{}
		// The next read tells at once what the address has.
		if err := saveListState(ctx, tx, id, st, "", now, nil); err != nil {
			return err
		}
		out = ADCSListUploaded{Key: src.Key, Number: snap.Checkpoint.Base.Number, NextUpdate: snap.NextUpdate}
		detail := map[string]any{"signer": src.Key, "number": snap.Checkpoint.Base.Number, "digest": snap.Checkpoint.Base.Digest}
		if snap.HasDelta {
			out.DeltaNumber = snap.Checkpoint.Delta.Number
			detail["delta_number"], detail["delta_digest"] = snap.Checkpoint.Delta.Number, snap.Checkpoint.Delta.Digest
		}
		if up.lower {
			detail["previous"] = previous
		}
		if err := s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "ca_profile.revocation_list.upload", ObjectType: "ca_profile", ObjectID: id, Detail: detail}); err != nil {
			return err
		}
		if err := s.syncListWarning(ctx, tx, id); err != nil {
			return err
		}
		saved = true
		return s.syncListUse(ctx, tx)
	})
	return out, saved, err
}

type adcsListReader struct{ s *Service }

func (s *Service) RegisterADCSListReader() {
	s.Engine.RegisterObserver(adcsListKind, adcsListReader{s})
}

// lookForADCSLists starts the checks for the keys of new certificates. The mark
// keeps an idle pass from verifying certificates again.
func (s *Service) lookForADCSLists(ctx context.Context) error {
	// The warning of a CA also ends when a key has nothing left to check.
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT p.ca_profile_id,EXISTS(SELECT 1 FROM alerts a WHERE a.object_type='ca_profile' AND a.object_id=c.id AND a.condition=? AND a.state='open')
 FROM adcs_profiles p JOIN ca_profiles c ON c.id=p.ca_profile_id WHERE p.crl_checks=1 AND c.retired_ms IS NULL AND c.source=? ORDER BY p.ca_profile_id`, listUnknown, store.CASourceADCS)
	if err != nil {
		return err
	}
	defer rows.Close()
	var ids []string
	warned := map[string]bool{}
	for rows.Next() {
		var id string
		var open bool
		if err := rows.Scan(&id, &open); err != nil {
			return err
		}
		ids = append(ids, id)
		warned[id] = open
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return err
	}
	unchanged := func(q store.Querier, id string) (store.CAProfile, bool, error) {
		ca, err := store.GetCAProfile(ctx, q, id)
		if err != nil {
			return ca, false, err
		}
		on, seen, err := windowscrl.Checks(ctx, q, id)
		if err != nil {
			return ca, false, err
		}
		mark, err := windowscrl.Mark(ctx, q, ca)
		return ca, !on || !ca.Retired.IsZero() || seen == mark, err
	}
	var errs []error
	for _, id := range ids {
		if _, same, err := unchanged(s.DB.SQL(), id); err != nil || same {
			if err == nil && warned[id] {
				err = s.DB.Tx(ctx, func(tx *sql.Tx) error { return s.syncListWarning(ctx, tx, id) })
			}
			errs = append(errs, err)
			continue
		}
		errs = append(errs, s.DB.Tx(ctx, func(tx *sql.Tx) error {
			ca, same, err := unchanged(tx, id)
			if err != nil || same {
				return err
			}
			if _, err := s.followADCSLists(ctx, tx, ca, s.Clock.Now()); err != nil {
				return err
			}
			return s.syncListWarning(ctx, tx, id)
		}))
	}
	return errors.Join(errs...)
}

// The ticket persists until the result commits. Repeated scheduler passes or
// a crash after a successful read cannot produce another request for it.
func (s *Service) scheduleADCSLists(ctx context.Context) error {
	if err := s.checkRestore(ctx); errors.Is(err, ErrConflict) {
		return nil
	} else if err != nil {
		return err
	}
	lookErr := s.lookForADCSLists(ctx)
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT l.ca_profile_id,l.ticket FROM adcs_revocation_lists l JOIN adcs_profiles p ON p.ca_profile_id=l.ca_profile_id
 JOIN ca_profiles c ON c.id=l.ca_profile_id WHERE p.crl_checks=1 AND l.enabled=1 AND l.base_review<>'' AND c.retired_ms IS NULL AND l.due_ms<=?`, store.Ms(s.Clock.Now()))
	if err != nil {
		return errors.Join(lookErr, err)
	}
	defer rows.Close()
	var jobs []engine.JobSpec
	for rows.Next() {
		var id, ticket string
		if err := rows.Scan(&id, &ticket); err != nil {
			return err
		}
		jobs = append(jobs, engine.JobSpec{Kind: adcsListKind, SubjectType: "ca_profile", SubjectID: id, LockKey: "adcs-list:" + id,
			IdempotencyKey: "adcs-list:" + ticket, Params: map[string]string{"ticket": ticket}, Actor: "system"})
	}
	if err = rows.Err(); err != nil {
		return err
	}
	errs := []error{lookErr}
	for _, job := range jobs {
		existing, created, err := s.Engine.Submit(ctx, job)
		// An operator cancellation can end a queued job without calling
		// Finished. Consume its ticket so the next observation can run.
		if err == nil && !created && existing.State == engine.JobCancelled {
			err = (adcsListReader{s}).record(ctx, existing, nil, nil, errors.New("The scheduled read was cancelled."))
		}
		errs = append(errs, err)
	}
	return errors.Join(append(errs, s.syncListUse(ctx, s.DB.SQL()))...)
}

func (h adcsListReader) Steps(engine.Job) []engine.Step {
	return []engine.Step{{Name: "read_revocation_list", Do: h.read}}
}

func (h adcsListReader) Gate(ctx context.Context, _ engine.Job, _ string) error {
	return h.s.checkRestore(ctx)
}
func (adcsListReader) Rejected(context.Context, engine.Job, string, *remote.Error) error { return nil }
func (adcsListReader) Retrying(context.Context, *sql.Tx, engine.Job) ([]string, error) {
	return nil, nil
}
func (h adcsListReader) Finished(ctx context.Context, j engine.Job, _ string, runErr error) error {
	if runErr == nil {
		return nil
	}
	return h.record(ctx, j, nil, nil, errors.New("Check the server and its access to the list."))
}

// listInput finds the row of a ticket, and what its key reads now. Without a
// row that is switched on there is nothing to do.
func listInput(ctx context.Context, q store.Querier, j engine.Job, now time.Time) (store.CAProfile, windowscrl.Source, windowscrl.Status, error) {
	var src windowscrl.Source
	var state windowscrl.Status
	ca, err := store.GetCAProfile(ctx, q, j.SubjectID)
	if err != nil || !ca.Retired.IsZero() {
		return ca, src, state, err
	}
	states, err := windowscrl.Load(ctx, q, ca.ID, now)
	if err != nil {
		return ca, src, state, err
	}
	for _, candidate := range states {
		if candidate.Enabled && candidate.Ticket == j.Params["ticket"] {
			state = candidate
			break
		}
	}
	if !state.Enabled {
		return ca, src, state, nil
	}
	sources, err := windowscrl.Discover(ctx, q, ca, now)
	if err != nil {
		return ca, src, state, err
	}
	for _, candidate := range sources {
		if candidate.Key == state.Key {
			src = candidate.For(state)
		}
	}
	return ca, src, state, nil
}

func (h adcsListReader) read(ctx context.Context, j engine.Job) error {
	s := h.s
	ca, src, state, err := listInput(ctx, s.DB.SQL(), j, s.Clock.Now())
	if err != nil || !state.Enabled {
		return err
	}
	if src.Base == "" || src.BaseReview != state.BaseReview {
		return h.reread(ctx, j)
	}
	snap, err := src.Read(ctx, s.Clock, s.Guard, s.Environments.DevicePolicy(ca.Environment, false), state.Checkpoint, state.Accepted)
	return h.record(ctx, j, &src, snap, err)
}

// reread drops a result whose source changed. A new ticket reads the new one.
func (h adcsListReader) reread(ctx context.Context, j engine.Job) error {
	s := h.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		ca, err := store.GetCAProfile(ctx, tx, j.SubjectID)
		if err != nil || !ca.Retired.IsZero() {
			return err
		}
		now := s.Clock.Now()
		if _, err := s.followADCSLists(ctx, tx, ca, now); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET ticket=?,due_ms=? WHERE ticket=?`, store.NewID("crl"), store.Ms(now), j.Params["ticket"]); err != nil {
			return err
		}
		return s.syncListWarning(ctx, tx, ca.ID)
	})
}

// takeList saves the evidence of a verified list for the versions of its key.
func takeList(ctx context.Context, tx *sql.Tx, id string, src windowscrl.Source, state *windowscrl.Status, snap *windowscrl.Snapshot, now time.Time) error {
	// A temporary delta outage must not undo an unexpired release
	// or lose a hold already seen on this very same base.
	keepDelta := !snap.HasDelta && state.Checkpoint.Base == snap.Checkpoint.Base && now.Before(state.DeltaExpires)
	if err := windowscrl.SaveEvidence(ctx, tx, id, src, snap, keepDelta); err != nil {
		return err
	}
	state.Read, state.Published, state.Expires = now, snap.BasePublished, snap.BaseExpires
	state.Checkpoint, state.Freshest = snap.Checkpoint, snap.Freshest
	if snap.HasDelta {
		state.Delta, state.DeltaExpires = snap.ThisUpdate, snap.NextUpdate
	} else if !keepDelta {
		state.Delta, state.DeltaExpires = time.Time{}, time.Time{}
	}
	state.Uploaded = keepDelta && state.Uploaded
	return nil
}

// saveListState writes a result under a new ticket. An answer to an earlier one
// that is still under way is then ignored.
func saveListState(ctx context.Context, tx *sql.Tx, id string, state windowscrl.Status, problem string, due time.Time, lower *windowscrl.LowerNumber) error {
	_, err := tx.ExecContext(ctx, `UPDATE adcs_revocation_lists SET problem=?,failed_ms=?,due_ms=?,ticket=?,read_ms=?,published_ms=?,expires_ms=?,
     delta_ms=?,delta_expires_ms=?,checkpoint=?,freshest=?,uploaded=?,lower_candidate=?,accepted_lower='null' WHERE ca_profile_id=? AND signer=?`,
		problem, store.NullMs(state.Failed), store.Ms(due), store.NewID("crl"), store.NullMs(state.Read), store.NullMs(state.Published), store.NullMs(state.Expires),
		store.NullMs(state.Delta), store.NullMs(state.DeltaExpires), store.JSONString(state.Checkpoint), store.JSONString(append([]string{}, state.Freshest...)), state.Uploaded, store.JSONString(lower), id, state.Key)
	return err
}

func (h adcsListReader) record(ctx context.Context, j engine.Job, from *windowscrl.Source, snap *windowscrl.Snapshot, readErr error) error {
	s := h.s
	id := j.SubjectID
	moved := false
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		now := s.Clock.Now()
		_, src, state, err := listInput(ctx, tx, j, now)
		if err != nil || !state.Enabled {
			return err
		}
		if from != nil && !from.Same(src) {
			moved = true
			return nil
		}
		if snap != nil {
			if now.Before(snap.BasePublished) || !now.Before(snap.BaseExpires) {
				snap, readErr = nil, errors.New("Check the server clock and publish a current full list.")
			} else if snap.HasDelta && (now.Before(snap.ThisUpdate) || !now.Before(snap.NextUpdate)) {
				snap.HasDelta = false
				snap.Entries = snap.BaseEntries
				snap.Checkpoint.Delta = state.Checkpoint.Delta
				readErr = errors.New("Publish a current delta file alongside the full list.")
			}
		}
		var lower *windowscrl.LowerNumber
		problem := ""
		if readErr != nil {
			errors.As(readErr, &lower)
			problem = readErr.Error()
			if lower != nil && state.Uploaded {
				name, uploaded := "full", state.Checkpoint.Base.Number
				if lower.Kind == "delta" {
					name, uploaded = "delta", state.Checkpoint.Delta.Number
				}
				problem = "The address still has " + name + " list " + lower.Number + ". The uploaded " + name + " list " + uploaded + " is newer. Copy the current file from the CA to the address."
			}
			if !strings.HasSuffix(problem, ".") {
				problem = strings.ToUpper(problem[:1]) + problem[1:] + "."
				if lower != nil {
					problem += " Confirm the restored list number with the CA administrator."
				} else if !strings.Contains(readErr.Error(), ". ") && !strings.HasPrefix(problem, "Check ") && !strings.HasPrefix(problem, "Review ") {
					problem += " Verify the file on the CA and copy it to the address shown here."
				}
			}
			// While the first retries of a delta go on, a failure of the full list is
			// a new one. The patience with the delta does not cover it.
			if state.Failed.IsZero() || snap == nil && state.RetryingDelta(now) {
				state.Failed = now
			}
		} else {
			state.Failed = time.Time{}
		}
		if snap != nil {
			if err := takeList(ctx, tx, id, src, &state, snap, now); err != nil {
				return err
			}
		}
		expiry := state.Expires
		if !state.DeltaExpires.IsZero() && now.Before(state.DeltaExpires) {
			expiry = state.DeltaExpires
		}
		wait := min(time.Hour, max(time.Minute, expiry.Sub(now)/2))
		if problem != "" {
			spacing := 10 * time.Minute
			if state.Quiet(now) {
				spacing = time.Hour
			}
			wait = spaced(spacing, j.ID, 0)
		}
		due := now.Add(wait)
		if expiry.After(now) && expiry.Before(due) {
			due = expiry
		}
		if err := saveListState(ctx, tx, id, state, problem, due, lower); err != nil {
			return err
		}
		if err := s.syncListWarning(ctx, tx, id); err != nil {
			return err
		}
		return s.syncListUse(ctx, tx)
	})
	if err != nil || !moved {
		return err
	}
	return h.reread(ctx, j)
}

// A recovery on one key must not clear a warning for another.
func (s *Service) syncListWarning(ctx context.Context, tx *sql.Tx, id string) error {
	now := s.Clock.Now()
	states, err := windowscrl.Load(ctx, tx, id, now)
	if err != nil {
		return err
	}
	failed := false
	for _, st := range states {
		failed = failed || st.Alerts(now)
	}
	if !failed {
		return s.Audit.CloseAlert(ctx, tx, "ca_profile", id, listUnknown)
	}
	open, err := store.OpenObjectAlerts(ctx, tx, "ca_profile", id)
	if err != nil || slices.Contains(open, listUnknown) {
		return err
	}
	return s.Audit.RaiseAlertEpisode(ctx, tx, "ca_profile", id, listUnknown, "A Windows CA list could not be read. Open Revocation list to check the address and the last signed results.", nil)
}

func (s *Service) syncListUse(ctx context.Context, q store.Querier) error {
	ids, err := store.ADCSListsInUse(ctx, q, s.Clock.Now())
	if err != nil {
		return err
	}
	rows, err := q.QueryContext(ctx, `SELECT object_id FROM alerts WHERE object_type='ca_profile' AND condition=? AND state='open'`, cause.ADCSListInUse)
	if err != nil {
		return err
	}
	defer rows.Close()
	open := map[string]bool{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return err
		}
		open[id] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, id := range ids {
		if open[id] {
			delete(open, id)
			continue
		}
		if err := s.Audit.RaiseAlertEpisode(ctx, q, "ca_profile", id, cause.ADCSListInUse, "A certificate still in use appears on this Windows CA’s revocation list. Check the affected versions and replace them.", nil); err != nil {
			return err
		}
	}
	for id := range open {
		if err := s.Audit.CloseAlert(ctx, q, "ca_profile", id, cause.ADCSListInUse); err != nil {
			return err
		}
	}
	return nil
}
