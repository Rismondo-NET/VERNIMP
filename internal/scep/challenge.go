package scep

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	wire "github.com/smallstep/scep"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	defaultChallengeLife = 24 * time.Hour
	maxChallengeLife     = 30 * 24 * time.Hour
)

// newChallenge has 160 random bits in characters every device keyboard has.
func newChallenge() (vault.Secret, error) {
	raw := make([]byte, 20)
	defer clear(raw)
	if _, err := rand.Read(raw); err != nil {
		return vault.Secret{}, err
	}
	text := make([]byte, base32.StdEncoding.EncodedLen(len(raw)))
	base32.StdEncoding.Encode(text, raw)
	return vault.NewSecret(text), nil
}

// maxChallengeUses bounds an enrollment secret that several devices share.
const maxChallengeUses = 1000

// Challenge is a one-time challenge or an enrollment secret without its value.
type Challenge struct {
	ID        string     `json:"id"`
	Names     []string   `json:"names"` // empty: every name of the profile
	MaxUses   int        `json:"maxUses"`
	Uses      int        `json:"uses"`
	State     string     `json:"state"` // open, used, revoked or expired
	CreatedAt time.Time  `json:"createdAt"`
	ExpiresAt time.Time  `json:"expiresAt"`
	UsedAt    *time.Time `json:"usedAt,omitempty"`
}

// CreateChallenge returns a challenge that authorizes one request, for no other
// names than the given ones. An enrollment secret for EST may authorize up to
// uses requests, and then needs no names: the profile still limits them.
func (s *Server) CreateChallenge(ctx context.Context, actor, profile string, names []string, uses int, life time.Duration) (Challenge, vault.Secret, error) {
	if life == 0 {
		life = defaultChallengeLife
	}
	if uses == 0 {
		uses = 1
	}
	if uses < 1 || uses > maxChallengeUses {
		return Challenge{}, vault.Secret{}, input("an enrollment secret authorizes between 1 and 1000 devices")
	}
	if life < time.Minute || life > maxChallengeLife {
		return Challenge{}, vault.Secret{}, input("a one-time challenge is valid between 1 minute and 30 days")
	}
	bound := []string{}
	for _, n := range names {
		if n = strings.TrimSpace(n); n != "" && !slices.Contains(bound, n) {
			bound = append(bound, n)
		}
	}
	if (len(bound) == 0 && uses == 1) || len(bound) > maxNames || slices.ContainsFunc(bound, func(n string) bool { return !cleanText(n, 1024) }) {
		return Challenge{}, vault.Secret{}, input("enter the names the device will request")
	}
	secret, err := newChallenge()
	if err != nil {
		return Challenge{}, secret, err
	}
	now := s.now()
	c := Challenge{ID: store.NewID("sco"), Names: bound, MaxUses: uses, State: "open", CreatedAt: now, ExpiresAt: now.Add(life)}
	err = s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, profile)
		if err != nil {
			return err
		}
		if p.Authorization != AuthOneTime {
			return input("this profile does not use one-time challenges")
		}
		if uses > 1 && p.Protocol != ProtocolEST {
			return input("a SCEP challenge authorizes one device. Use a shared challenge for several")
		}
		digest := sha256.Sum256(secret.Reveal())
		if _, err := tx.ExecContext(ctx, "INSERT INTO scep_challenges(id,profile_id,digest,names,max_uses,created_by,created_ms,expires_ms) VALUES(?,?,?,?,?,?,?,?)",
			c.ID, profile, digest[:], store.JSONString(bound), uses, actor, store.Ms(now), store.Ms(c.ExpiresAt)); err != nil {
			return err
		}
		return s.event(ctx, tx, actor, p.Protocol+".challenge_created", profile, map[string]any{"challenge": c.ID, "names": bound, "uses": uses, "expires": c.ExpiresAt.UTC().Format(time.RFC3339)})
	})
	if err != nil {
		secret.Zero()
	}
	return c, secret, err
}

func (s *Server) Challenges(ctx context.Context, profile string) ([]Challenge, error) {
	if _, err := s.profile(ctx, s.db(), profile); err != nil {
		return nil, err
	}
	rows, err := s.db().QueryContext(ctx, `SELECT id,names,max_uses,`+challengeUses+`,created_ms,expires_ms,used_ms,revoked_ms IS NOT NULL FROM scep_challenges c
		WHERE profile_id=? ORDER BY created_ms DESC,id LIMIT 500`, profile)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Challenge{}
	for rows.Next() {
		var c Challenge
		var names string
		var created, expires int64
		var used sql.NullInt64
		var revoked bool
		if err := rows.Scan(&c.ID, &names, &c.MaxUses, &c.Uses, &created, &expires, &used, &revoked); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(names), &c.Names); err != nil {
			return nil, err
		}
		c.CreatedAt, c.ExpiresAt = store.T(created), store.T(expires)
		switch {
		case used.Valid:
			at := store.T(used.Int64)
			c.UsedAt, c.State = &at, "used"
		case revoked:
			c.State = "revoked"
		case !s.now().Before(c.ExpiresAt):
			c.State = "expired"
		default:
			c.State = "open"
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

func (s *Server) RevokeChallenge(ctx context.Context, actor, profile, id string) error {
	return s.ca.DB.Tx(ctx, func(tx *sql.Tx) error {
		p, err := s.profile(ctx, tx, profile)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, "UPDATE scep_challenges SET revoked_ms=? WHERE id=? AND profile_id=? AND used_ms IS NULL AND revoked_ms IS NULL",
			store.Ms(s.now()), id, profile)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			var known bool
			if err := tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM scep_challenges WHERE id=? AND profile_id=?)", id, profile).Scan(&known); err != nil {
				return err
			}
			if !known {
				return store.ErrNotFound
			}
			return conflict("this challenge was already used or revoked")
		}
		return s.event(ctx, tx, actor, p.Protocol+".challenge_revoked", profile, map[string]any{"challenge": id})
	})
}

// challengeUses counts the requests that the challenge c has authorized.
const challengeUses = `(SELECT count(*) FROM scep_requests WHERE challenge_id=c.id)`

// useChallenge spends one use of a challenge in the transaction that issues. A
// request that fails afterwards does not spend it.
func (s *Server) useChallenge(ctx context.Context, tx *sql.Tx, profile, presented string, who identity) (string, error) {
	id, last, err := s.openChallenge(ctx, tx, profile, presented, who)
	if err == nil && last {
		_, err = tx.ExecContext(ctx, "UPDATE scep_challenges SET used_ms=? WHERE id=?", store.Ms(s.now()), id)
	}
	return id, err
}

// openChallenge finds the challenge that authorizes a request for the names of
// who. last says that it has one use left.
func (s *Server) openChallenge(ctx context.Context, q store.Querier, profile, presented string, who identity) (id string, last bool, err error) {
	digest := sha256.Sum256([]byte(presented))
	var names string
	var expires int64
	var closed bool
	err = q.QueryRowContext(ctx, `SELECT id,names,expires_ms,used_ms IS NOT NULL OR revoked_ms IS NOT NULL,`+challengeUses+`+1>=max_uses FROM scep_challenges c
		WHERE profile_id=? AND digest=?`, profile, digest[:]).Scan(&id, &names, &expires, &closed, &last)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, refuse(wire.BadRequest, causeChallenge)
	}
	if err != nil {
		return "", false, err
	}
	if closed || !s.now().Before(store.T(expires)) {
		return "", false, refuse(wire.BadRequest, causeChallengeUsed)
	}
	var bound []string
	if err := json.Unmarshal([]byte(names), &bound); err != nil {
		return "", false, err
	}
	if len(bound) == 0 {
		return id, last, nil
	}
	requested := who.names()
	if cn := who.commonName(); cn != "" {
		requested = append(requested, cn)
	}
	for _, name := range requested {
		if !slices.ContainsFunc(bound, func(b string) bool { return strings.EqualFold(b, name) }) {
			return "", false, refuse(wire.BadRequest, causeChallengeName)
		}
	}
	return id, last, nil
}

// checkCollector decides who may have the outcome of a request that a device
// repeats. SCEP encrypts the reply to the key of the device. EST does not, so
// the device has to present the secret again that authorized the request, even
// if it is used up, or another one that would authorize it now.
func (s *Server) checkCollector(ctx context.Context, q store.Querier, p Profile, known record, r *request) error {
	digest := sha256.Sum256([]byte(r.secret))
	var spent bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_requests q JOIN scep_challenges c ON c.id=q.challenge_id
		WHERE q.id=? AND c.digest=? AND c.revoked_ms IS NULL)`, known.id, digest[:]).Scan(&spent); err != nil || spent {
		return err
	}
	_, _, err := s.openChallenge(ctx, q, p.ID, r.secret, r.identity)
	return err
}

// liveChallenge says whether text is a one-time challenge of any profile that
// could still be used.
func (s *Server) liveChallenge(ctx context.Context, q store.Querier, text string) (bool, error) {
	digest := sha256.Sum256([]byte(text))
	var live bool
	err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM scep_challenges WHERE digest=? AND used_ms IS NULL AND revoked_ms IS NULL AND expires_ms>?)`,
		digest[:], store.Ms(s.now())).Scan(&live)
	return live, err
}
