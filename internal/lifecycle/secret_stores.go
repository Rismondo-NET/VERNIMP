package lifecycle

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/Rismondo-NET/VERNIMP/internal/acme"
	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	causes "github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/secretstore"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

// SecretStoreChange is the action a person confirms to change a secret store.
const SecretStoreChange = "secret_store.change"

const (
	maxSecretStores = 50
	// How often the scheduler looks whether refused credentials were changed in
	// their stores, how long one pass may take, and what of it is kept to sign out
	// of the store after the last read. A read with less time than storeCheckLeast
	// waits for the next pass.
	storeCheckEvery = 5 * time.Minute
	storeCheckPass  = 15 * time.Second
	storeCheckEnd   = 5 * time.Second
	storeCheckLeast = 2 * time.Second
	// How many stopped orders one pass looks at. The next one goes on after them.
	continuedOrders = 20
)

// Credential is a credential as an administrator gives it: typed, or in a secret
// store. A DNS provider can have both, the values in the store and the rest typed.
type Credential struct {
	Typed vault.Secret
	From  *StoreChoice
}

// Typed is a credential without a secret store.
func Typed(s vault.Secret) Credential { return Credential{Typed: s} }

// StoreChoice is the place of a credential in a secret store. Fields says for
// each field of the credential which field of the secret has it.
type StoreChoice struct {
	StoreID string            `json:"storeId"`
	Mount   string            `json:"mount"`
	Path    string            `json:"path"`
	Fields  map[string]string `json:"fields"`
}

// resolved is a credential that can be checked and stored. value is the whole
// one; for a place in a store, sealed is only what was typed beside it.
type resolved struct {
	value, sealed vault.Secret
	place         *store.StoreCredential
}

// resolve reads a credential that is in a store, once, so that saving it proves
// that it can be read. names are the fields a store can fill; text says that they
// are the parts of one text, which then all come from the store.
func (s *Service) resolve(ctx context.Context, c Credential, names []string, text bool) (resolved, error) {
	if c.From == nil {
		return resolved{value: c.Typed, sealed: c.Typed}, nil
	}
	if approval.IsMCP(ctx) {
		return resolved{}, authz.ErrRole
	}
	if len(names) == 0 {
		return resolved{}, invalid("this credential cannot come from a secret store. Enter it here")
	}
	place := store.StoreCredential{StoreID: c.From.StoreID, Form: store.StoreFormObject}
	if text {
		place.Form = store.StoreFormText
	}
	var valid bool
	if place.Mount, valid = secretstore.CleanPath(c.From.Mount); !valid {
		return resolved{}, invalid("enter the mount of the secret, for example secret")
	}
	if place.Path, valid = secretstore.CleanPath(c.From.Path); !valid {
		return resolved{}, invalid("enter the path of the secret without the mount")
	}
	for _, name := range names {
		from, chosen := c.From.Fields[name]
		switch {
		case !chosen && text:
			return resolved{}, invalid("choose the field of the secret for %q", name)
		case chosen && !secretstore.ValidField(from):
			return resolved{}, invalid("the field of the secret for %q is not a valid name", name)
		case chosen:
			place.Fields = append(place.Fields, store.StoreField{Name: name, From: from})
		}
	}
	if len(place.Fields) == 0 || len(place.Fields) != len(c.From.Fields) {
		return resolved{}, invalid("only these fields can come from a secret store: %s", strings.Join(names, ", "))
	}
	typed := c.Typed
	if text {
		if !typed.IsZero() {
			return resolved{}, invalid("enter the credential or choose a secret store, not both")
		}
	} else {
		if typed.IsZero() {
			typed = vault.SecretString("{}")
		}
		var members map[string]json.RawMessage
		if json.Unmarshal(typed.Reveal(), &members) != nil {
			return resolved{}, invalid("the credential is a JSON object")
		}
		for name := range members {
			if slices.ContainsFunc(place.Fields, func(f store.StoreField) bool { return strings.EqualFold(f.Name, name) }) {
				return resolved{}, invalid("the field %q is typed and in the secret store. Choose one", name)
			}
		}
	}
	db := s.DB.SQL()
	st, err := store.GetSecretStore(ctx, db, place.StoreID)
	if errors.Is(err, store.ErrNotFound) {
		return resolved{}, conflictf("this secret store no longer exists. Choose another one")
	} else if err != nil {
		return resolved{}, err
	}
	signIn, err := s.Keys.Get(ctx, db, st.CredentialSecretID, st.ID, keystore.PurposeSecretStore)
	if err != nil {
		return resolved{}, err
	}
	defer signIn.Zero()
	value, _, err := s.SecretStores.Fetch(ctx, st, signIn, place, typed)
	if err != nil {
		return resolved{}, err
	}
	return resolved{value: value, sealed: typed, place: &place}, nil
}

// put seals a credential, and with a place in a store records that place.
func (s *Service) put(ctx context.Context, tx *sql.Tx, objectID, purpose string, c resolved) (string, error) {
	id, err := s.Keys.Put(ctx, tx, objectID, purpose, c.sealed)
	if err != nil || c.place == nil {
		return id, err
	}
	if _, err := store.GetSecretStore(ctx, tx, c.place.StoreID); errors.Is(err, store.ErrNotFound) {
		return "", conflictf("this secret store no longer exists. Choose another one")
	} else if err != nil {
		return "", err
	}
	place := *c.place
	place.SecretID = id
	return id, store.PutStoreCredential(ctx, tx, place)
}

// resolveConnection is resolve for the credential of a connection.
func (s *Service) resolveConnection(ctx context.Context, a adapters.Adapter, c Credential) (resolved, error) {
	names, object := CredentialParts(a.Manifest())
	return s.resolve(ctx, c, names, !object)
}

// CredentialParts are the fields of a connection's credential that a secret store
// can fill, in their order, and whether they form a JSON object. A connection
// without a credential that somebody enters has none.
func CredentialParts(m adapters.Manifest) (names []string, object bool) {
	if m.SignIn == nil || m.Capabilities.InProcess || m.Capabilities.AsyncExternalActor {
		return nil, false
	}
	format := m.SignIn.Format
	if strings.HasPrefix(format, "{") {
		d := json.NewDecoder(strings.NewReader(format))
		for i := 0; ; i++ {
			t, err := d.Token()
			if err != nil {
				return names, true
			}
			// The tokens are the bracket, then names and values in turn.
			if name, ok := t.(string); ok && i%2 == 1 {
				names = append(names, name)
			}
		}
	}
	if !strings.Contains(format, ":") {
		return []string{"credential"}, false
	}
	return strings.Split(format, ":"), false
}

// dnsStoreFields are the fields of a DNS provider's credential that a store can
// fill: its secrets, never an address or an option.
func (s *Service) dnsStoreFields(provider string) []string {
	def, err := s.DNS.Lookup(provider)
	if err != nil || def.Delegated {
		return nil // the names of its accounts are needed before the credential is used
	}
	var names []string
	for _, f := range def.Fields {
		if f.Secret {
			names = append(names, f.Name)
		}
	}
	return names
}

// SecretStoreInfo is a store with what uses it.
type SecretStoreInfo struct {
	store.SecretStore
	Uses []store.StoreCredentialUse
}

// SecretStores lists the stores of this tenant.
func (a Acting) SecretStores(ctx context.Context) ([]SecretStoreInfo, error) {
	if err := a.allowSecretStores(ctx); err != nil {
		return nil, err
	}
	all, err := store.ListSecretStores(ctx, a.s.DB.SQL())
	if err != nil {
		return nil, err
	}
	uses, err := store.StoreCredentialUses(ctx, a.s.DB.SQL())
	if err != nil {
		return nil, err
	}
	out := make([]SecretStoreInfo, len(all))
	for i, st := range all {
		out[i].SecretStore = st
		for _, u := range uses {
			if u.StoreID == st.ID {
				out[i].Uses = append(out[i].Uses, u)
			}
		}
	}
	return out, nil
}

// StoredIn says for each DNS provider and connection where its credential is, if
// that is a secret store. Only administrators see it.
func (a Acting) StoredIn(ctx context.Context) (map[string]store.StoreCredentialUse, error) {
	if err := a.allowSecretStores(ctx); err != nil {
		return nil, err
	}
	uses, err := store.StoreCredentialUses(ctx, a.s.DB.SQL())
	out := make(map[string]store.StoreCredentialUse, len(uses))
	for _, u := range uses {
		out[u.ID] = u
	}
	return out, err
}

// SecretStoreInput is a store as an administrator enters it. On a change, an
// empty SecretID keeps the stored one.
type SecretStoreInput struct {
	Name, Address, TrustedRootsPEM, Namespace, RoleID string
	SecretID                                          vault.Secret
	Revision                                          int64
}

func (in SecretStoreInput) checked() (SecretStoreInput, error) {
	in.Name = strings.TrimSpace(in.Name)
	in.RoleID = strings.TrimSpace(in.RoleID)
	in.Namespace = strings.Trim(strings.TrimSpace(in.Namespace), "/")
	in.TrustedRootsPEM = strings.TrimSpace(in.TrustedRootsPEM)
	if err := errors.Join(checkName(in.Name), checkPEM("trustedRootsPem", in.TrustedRootsPEM)); err != nil {
		return in, err
	}
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(in.Address), "/"))
	if err != nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || !validHostName(u.Hostname()) {
		return in, invalid("enter the address of the store as https://bao.example.test:8200")
	}
	host := normalHost(u.Hostname())
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		host = "[" + host + "]"
	}
	if port := u.Port(); port != "" {
		host += ":" + port
	}
	in.Address = "https://" + host
	plain := func(s string) bool {
		return len(s) <= 200 && !strings.ContainsFunc(s, func(r rune) bool { return r > unicode.MaxASCII || unicode.IsSpace(r) || unicode.IsControl(r) })
	}
	if in.RoleID == "" || !plain(in.RoleID) {
		return in, invalid("enter the role ID of the AppRole")
	}
	if !plain(in.Namespace) {
		return in, invalid("the namespace has a character that is not allowed")
	}
	return in, nil
}

func (a Acting) allowSecretStores(ctx context.Context) error {
	if approval.IsMCP(ctx) {
		return authz.ErrRole
	}
	return a.allow(authz.Manage)
}

// CreateSecretStore signs in to a store and saves it.
func (a Acting) CreateSecretStore(ctx context.Context, in SecretStoreInput) (store.SecretStore, error) {
	return a.saveSecretStore(ctx, "", in)
}

// ChangeSecretStore signs in with the new settings and replaces the old ones.
// Everything that uses the store uses them from its next call on.
func (a Acting) ChangeSecretStore(ctx context.Context, id string, in SecretStoreInput) error {
	_, err := a.saveSecretStore(ctx, id, in)
	return err
}

func (a Acting) saveSecretStore(ctx context.Context, id string, in SecretStoreInput) (store.SecretStore, error) {
	var none store.SecretStore
	if err := a.allowSecretStores(ctx); err != nil {
		return none, err
	}
	in, err := in.checked()
	if err != nil {
		return none, err
	}
	s, db := a.s, a.s.DB.SQL()
	next := store.SecretStore{ID: id, Kind: store.SecretStoreOpenBao, Created: s.Clock.Now()}
	changed := errShownChanged()
	signIn := vault.NewSecret([]byte(strings.TrimSpace(string(in.SecretID.Reveal()))))
	defer signIn.Zero()
	fresh := !signIn.IsZero()
	if id != "" {
		if next, err = store.GetSecretStore(ctx, db, id); err != nil {
			return none, err
		}
		if next.Revision != in.Revision {
			return none, changed
		}
		if !fresh {
			// The stored secret ID never goes to a place it was not entered for.
			if next.Address != in.Address {
				return none, invalid("enter the secret ID again to change the address")
			}
			if signIn, err = s.Keys.Get(ctx, db, next.CredentialSecretID, id, keystore.PurposeSecretStore); err != nil {
				return none, err
			}
		}
	} else if next.ID = store.NewID("sst"); !fresh {
		return none, invalid("enter the secret ID of the AppRole")
	}
	before := next.Name
	next.Name, next.Address, next.TrustedRootsPEM, next.Namespace, next.RoleID = in.Name, in.Address, in.TrustedRootsPEM, in.Namespace, in.RoleID
	if _, err := s.SecretStores.Names(ctx, next, signIn, "", ""); err != nil {
		return none, err
	}
	old := next.CredentialSecretID
	next.Revision++
	action := "secret_store.created"
	if id != "" {
		action = "secret_store.changed"
	}
	err = s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		all, err := store.ListSecretStores(ctx, tx)
		if err != nil {
			return err
		}
		if id != "" {
			if err := approval.RequireConfirmation(ctx, tx, s.Clock.Now(), SecretStoreChange); err != nil {
				return err
			}
			if !slices.ContainsFunc(all, func(st store.SecretStore) bool { return st.ID == id && st.Revision == in.Revision }) {
				return changed
			}
		} else if len(all) >= maxSecretStores {
			return conflictf("there can be %d secret stores", maxSecretStores)
		}
		if fresh {
			if next.CredentialSecretID, err = s.Keys.Put(ctx, tx, next.ID, keystore.PurposeSecretStore, signIn); err != nil {
				return err
			}
		}
		if err := store.SaveSecretStore(ctx, tx, next); errors.Is(err, store.ErrConflict) {
			return conflictf("a secret store called %s already exists. Choose another name", next.Name)
		} else if err != nil {
			return err
		}
		if fresh && old != "" {
			if err := store.DeleteSecret(ctx, tx, old); err != nil {
				return err
			}
		}
		if err := s.goOnWithStore(ctx, tx, a.who.ID, before); err != nil {
			return err
		}
		detail := map[string]any{"name": next.Name, "address": next.Address, "secretIdReplaced": fresh}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: action, ObjectType: "secret_store", ObjectID: next.ID, Detail: detail})
	})
	return next, err
}

// DeleteSecretStore removes a store that no DNS provider or connection uses.
func (a Acting) DeleteSecretStore(ctx context.Context, id string) error {
	if err := a.allowSecretStores(ctx); err != nil {
		return err
	}
	s := a.s
	return s.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := requireGlobalAdministrator(ctx, tx, a.who.ID); err != nil {
			return err
		}
		st, err := store.GetSecretStore(ctx, tx, id)
		if err != nil {
			return err
		}
		uses, err := store.StoreCredentialUses(ctx, tx)
		if err != nil {
			return err
		}
		var names []string
		for _, u := range uses {
			if u.StoreID == id {
				names = append(names, u.Name)
			}
		}
		if len(names) != 0 {
			return conflictf("%s is still used by %s. Replace the credential there first", st.Name, someOf(names))
		}
		if err := store.DeleteSecretStore(ctx, tx, id); err != nil {
			return err
		}
		if err := store.DeleteSecret(ctx, tx, st.CredentialSecretID); err != nil {
			return err
		}
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: a.who.ID, Action: "secret_store.deleted", ObjectType: "secret_store", ObjectID: id, Detail: map[string]any{"name": st.Name}})
	})
}

// TestSecretStore signs in and, with a mount and a path, returns the names of the
// fields there.
func (a Acting) TestSecretStore(ctx context.Context, id, mount, path string) ([]string, error) {
	if err := a.allowSecretStores(ctx); err != nil {
		return nil, err
	}
	s, db := a.s, a.s.DB.SQL()
	if mount != "" || path != "" {
		var okMount, okPath bool
		if mount, okMount = secretstore.CleanPath(mount); !okMount {
			return nil, invalid("enter the mount of the secret, for example secret")
		}
		if path, okPath = secretstore.CleanPath(path); !okPath {
			return nil, invalid("enter the path of the secret without the mount")
		}
	}
	st, err := store.GetSecretStore(ctx, db, id)
	if err != nil {
		return nil, err
	}
	signIn, err := s.Keys.Get(ctx, db, st.CredentialSecretID, st.ID, keystore.PurposeSecretStore)
	if err != nil {
		return nil, err
	}
	defer signIn.Zero()
	names, err := s.SecretStores.Names(ctx, st, signIn, mount, path)
	event := audit.Event{Actor: a.who.ID, Action: "secret_store.tested", ObjectType: "secret_store", ObjectID: id, Detail: map[string]any{"mount": mount, "path": path}}
	if err != nil {
		event.Outcome = audit.OutcomeFailed
		return names, errors.Join(err, s.Audit.Append(context.WithoutCancel(ctx), event))
	}
	return names, s.DB.Tx(context.WithoutCancel(ctx), func(tx *sql.Tx) error {
		if err := s.Audit.AppendTx(ctx, tx, event); err != nil {
			return err
		}
		return s.goOnWithStore(ctx, tx, a.who.ID, st.Name)
	})
}

// goOnWithStore lets the jobs that wait because a store could not be used try
// again now, after a person saw it working.
func (s *Service) goOnWithStore(ctx context.Context, tx *sql.Tx, actor, name string) error {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM jobs WHERE state='queued' AND cause_code IN (?,?,?,?,?) AND json_extract(cause_evidence,'$.secretStore')=?`,
		causes.SecretStoreSignIn, causes.SecretStoreLocked, causes.SecretStoreUnreachable, causes.SecretStoreUntrusted, causes.SecretStoreAddressRefused, name)
	ids, err := texts(rows, err)
	if err != nil {
		return err
	}
	for _, id := range ids {
		if _, err := s.Engine.RunNowIn(ctx, tx, id, actor, nil); err != nil && !errors.Is(err, engine.ErrNotWaiting) {
			return err
		}
	}
	return nil
}

func texts(rows *sql.Rows, err error) ([]string, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, err
		}
		out = append(out, text)
	}
	return out, errors.Join(rows.Err(), rows.Close())
}

// checkStoredCredentials lets a refused credential be used again as soon as its
// store holds another version of it. The refused version is never sent again.
// The one that waits longest is asked for first. Only a store that cannot be used
// at all is left out for the rest of the pass.
func (s *Service) checkStoredCredentials(ctx context.Context) error {
	now := s.Clock.Now()
	if s.SecretStores == nil || now.Before(s.nextStoreCheck) {
		return nil
	}
	s.nextStoreCheck = now.Add(storeCheckEvery)
	uses, err := store.StoreCredentialUses(ctx, s.DB.SQL())
	if err != nil {
		return err
	}
	uses = slices.DeleteFunc(uses, func(u store.StoreCredentialUse) bool { return u.RefusedVersion == "" })
	refused := slices.DeleteFunc(slices.Clone(uses), func(u store.StoreCredentialUse) bool { return u.Status != store.StatusCredentialRejected })
	asked := make(map[string]time.Time, len(refused))
	for _, u := range refused {
		asked[u.ID] = s.storeAsked[u.ID]
	}
	s.storeAsked = asked
	slices.SortFunc(refused, func(a, b store.StoreCredentialUse) int {
		return cmp.Or(asked[a.ID].Compare(asked[b.ID]), strings.Compare(a.ID, b.ID))
	})
	unusable := map[string]bool{}
	var errs []error
	var first string
	if len(refused) > 0 {
		first = refused[0].ID
	}
	for _, u := range refused {
		if unusable[u.StoreID] {
			continue
		}
		// Only the first read has all the time of a pass.
		left := storeCheckPass - storeCheckEnd - s.Clock.Now().Sub(now)
		if left < storeCheckLeast {
			break
		}
		limited, cancel := clock.WithTimeout(ctx, left)
		version, err := s.SecretStores.Version(limited, s.DB.SQL(), u.StoreCredential)
		cutShort := err != nil && u.ID != first && limited.Err() != nil
		cancel()
		if cutShort {
			// It keeps its turn, and is among the first of the next pass.
			break
		}
		asked[u.ID] = now
		if err != nil {
			// The alert about the refused credential is open, and the next pass
			// asks again.
			unusable[u.StoreID] = secretstore.Unusable(err)
			continue
		}
		if version != u.RefusedVersion {
			errs = append(errs, s.useChangedCredential(ctx, u, version))
		}
	}
	if slices.ContainsFunc(uses, func(u store.StoreCredentialUse) bool { return u.Kind == "dns_profile" }) {
		errs = append(errs, s.DB.Tx(ctx, func(tx *sql.Tx) error {
			last, err := s.continueOrders(ctx, tx, "", s.ordersSeen)
			if err == nil {
				s.ordersSeen = last
			}
			return err
		}))
	}
	return errors.Join(errs...)
}

// continuedParam keeps which refused version of a DNS credential an order was
// continued after. It goes on by itself once for each.
const continuedParam = "continued_after_refusal"

// continueOrders retries the orders that stopped because their DNS provider
// refused a credential from a secret store, once the store has another one. It
// is the retry of the console. What it is about is read in the transaction that
// starts it: a certificate that was paused, archived or ordered again meanwhile,
// and an order with an unknown outcome, stay as they are. A scheduled renewal goes
// on through the scheduler, which looks at the clock, the dates and the number of
// attempts first (renewalCredentialRejected). With a certificate it looks only at
// that one. It returns where the next pass goes on.
func (s *Service) continueOrders(ctx context.Context, tx *sql.Tx, certificateID string, after int64) (last int64, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT j.rowid,j.id,p.id,c.refused_version FROM jobs j
		JOIN certificates cert ON cert.id=j.subject_id
		JOIN dns_profiles p ON p.id=json_extract(j.cause_evidence,'$.dnsProfileId')
		JOIN secret_store_credentials c ON c.secret_id=p.credential_secret_id
		WHERE j.kind=? AND j.subject_type='certificate' AND j.state IN ('failed','needs_attention') AND j.cause_code IN (?,?,?)
		AND c.refused_version<>'' AND COALESCE(json_extract(j.params,'$.`+continuedParam+`'),'')<>c.refused_version
		AND p.status=? AND COALESCE(json_extract(j.params,'$.action'),'')<>?
		AND cert.paused=0 AND cert.archived=0
		AND NOT EXISTS (SELECT 1 FROM jobs n WHERE n.kind=j.kind AND n.subject_id=j.subject_id AND n.rowid>j.rowid)
		AND NOT EXISTS (SELECT 1 FROM versions v WHERE v.certificate_id=cert.id AND v.created_ms>=j.created_ms)`+outcomeKnown+`
		AND j.rowid>? AND ? IN ('',cert.id) ORDER BY j.rowid LIMIT ?`,
		acme.Kind, causes.CredentialRejected, causes.DNSProviderAuth, causes.DNSKeyRejected, store.StatusOK, approval.ActionRenew, after, certificateID, continuedOrders)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	type stopped struct{ job, profile, version string }
	var found []stopped
	for rows.Next() {
		var o stopped
		if err := rows.Scan(&last, &o.job, &o.profile, &o.version); err != nil {
			return 0, err
		}
		found = append(found, o)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	if len(found) < continuedOrders {
		last = 0
	}
	for _, o := range found {
		// One that may not start now, for example without an approval, waits for
		// a person, as before.
		if _, err := startOne(ctx, tx, func() error { return s.continueOrder(ctx, tx, o.job, o.profile, o.version) }); err != nil {
			return 0, err
		}
	}
	return last, nil
}

func (s *Service) continueOrder(ctx context.Context, tx *sql.Tx, jobID, profileID, version string) error {
	j, err := engine.JobIn(ctx, tx, jobID)
	if err != nil {
		return err
	}
	// The order can bring a change of the certificate, with other providers.
	c, err := s.certificateForJob(ctx, tx, j.SubjectID, j.ID)
	if errors.Is(err, authz.ErrEnvironment) {
		return conflictf("%v", err) // the CA of this order, not of the others
	} else if err != nil {
		return err
	}
	if !slices.Contains(c.DNSProfileIDs, profileID) {
		return conflictf("this order does not use DNS provider %s any more", profileID)
	}
	for _, id := range c.DNSProfileIDs {
		if p, err := store.GetDNSProfile(ctx, tx, id); err != nil {
			return err
		} else if p.Status != store.StatusOK || !p.Retired.IsZero() {
			return conflictf("DNS provider %s of this order cannot be used now", id)
		}
	}
	step := &repairStep{order: tx}
	if _, err := s.retryExplained(ctx, "system", j, RetryOptions{repair: step}); err != nil {
		return err
	}
	if _, err := step.start(tx); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE jobs SET params=json_set(params,'$.`+continuedParam+`',?) WHERE id=?`, version, jobID); err != nil {
		return err
	}
	return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: "system", Action: "certificate.order_continued", ObjectType: "certificate", ObjectID: j.SubjectID,
		Detail: map[string]any{"job": jobID, "dnsProfile": profileID, "reason": "the credential of the DNS provider changed in its secret store"}})
}

// useChangedCredential takes back the refusal and, in the same transaction,
// continues the deliveries that stopped because of it.
func (s *Service) useChangedCredential(ctx context.Context, u store.StoreCredentialUse, version string) error {
	steps, err := s.stoppedByCredential(ctx, u)
	if err != nil {
		return err
	}
	stale := errors.New("changed meanwhile")
	err = s.changed(ctx, "system", u.Kind, u.ID, u.Kind+".credential_changed_in_store", func(tx *sql.Tx) error {
		// A refusal may have been recorded since the store was asked.
		if c, err := store.GetStoreCredential(ctx, tx, u.SecretID); err != nil {
			return err
		} else if c.RefusedVersion == version {
			return stale
		}
		var status, secretID string
		set := store.SetConnectionStatus
		if u.Kind == "dns_profile" {
			p, err := store.GetDNSProfile(ctx, tx, u.ID)
			if err != nil {
				return err
			}
			status, secretID, set = p.Status, p.CredentialSecretID, store.SetDNSStatus
		} else {
			p, err := store.GetConnectionProfile(ctx, tx, u.ID)
			if err != nil {
				return err
			}
			status, secretID = p.Status, p.AuthSecretID
		}
		if secretID != u.SecretID || status != store.StatusCredentialRejected {
			return stale
		}
		if err := set(ctx, tx, u.ID, store.StatusOK, ""); err != nil {
			return err
		}
		for _, step := range steps {
			// One that may not start now waits for a person, as before.
			if _, err := startOne(ctx, tx, func() error { _, err := step.start(tx); return err }); err != nil {
				return err
			}
		}
		return nil
	})
	if errors.Is(err, stale) || errors.Is(err, store.ErrNotFound) {
		return nil
	}
	return err
}

const outcomeKnown = ` AND NOT EXISTS (SELECT 1 FROM steps WHERE job_id=j.id AND state IN ('intended','unknown'))`

// stoppedByCredential prepares the retry of the deliveries that stopped because
// this credential was refused. It is the retry of the console, which checks
// everything again when it starts. Work with an unknown outcome is left to a
// person: its credential can be refused at the read-back as well. The orders of a
// DNS provider go on in continueOrders.
func (s *Service) stoppedByCredential(ctx context.Context, u store.StoreCredentialUse) ([]*repairStep, error) {
	if u.Kind == "dns_profile" {
		return nil, nil
	}
	rows, err := s.DB.SQL().QueryContext(ctx, `SELECT j.id`+credentialStoppedFrom+` AND p.id=?`+outcomeKnown+` ORDER BY d.created_ms,d.rowid`, u.ID)
	ids, err := texts(rows, err)
	if err != nil {
		return nil, err
	}
	var steps []*repairStep
	for _, id := range ids {
		w, err := ReadStoppedWork(ctx, s.DB.SQL(), id)
		if err != nil {
			return nil, err
		}
		step := &repairStep{}
		options := RetryOptions{repair: step, RecoveryConnectionID: u.ID}
		if !w.Planned {
			options.ReviewedBindings = w.ReviewedBindings()
		}
		if _, err := s.retryExplained(ctx, "system", w.Job, options); err != nil {
			if !explained(err) {
				return nil, err
			}
			continue
		}
		steps = append(steps, step)
	}
	return steps, nil
}
