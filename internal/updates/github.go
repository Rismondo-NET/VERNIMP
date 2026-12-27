// Package updates implements the unprivileged release catalog and the wire
// contract with the root updater. Neither a caller nor a release supplies a URL.
package updates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/netguard"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const apiHost = "api.github.com"
const MaxAssetSize = 512 << 20

var assetHosts = []string{"release-assets.githubusercontent.com", "objects.githubusercontent.com"}
var versionRE = regexp.MustCompile(`^(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})$`)
var commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
var digestRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
var repoRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}$`)
var tokenRE = regexp.MustCompile(`^[A-Za-z0-9_]{1,512}$`)

func ValidVersion(v string) bool     { return versionRE.MatchString(v) }
func ValidToken(s vault.Secret) bool { return s.IsZero() || tokenRE.Match(s.Reveal()) }
func ValidRepository(s string) bool  { return repoRE.MatchString(s) }

// PublicRepository is the canonical public release source. Its releases are
// read anonymously: no stored read token is loaded, handed to root or sent.
const PublicRepository = "Rismondo-NET/VERNIMP"

// IsPublicRepository reports whether repo names PublicRepository. GitHub owner
// and repository names are case-insensitive.
func IsPublicRepository(repo string) bool { return strings.EqualFold(repo, PublicRepository) }

// Newer compares stable semver components numerically. An installed development
// build precedes the stable version sharing its numeric components.
func Newer(candidate, installed string) bool {
	a := versionRE.FindStringSubmatch(candidate)
	base, commit, dev := strings.Cut(installed, "-dev.")
	b := versionRE.FindStringSubmatch(base)
	if a == nil || b == nil || dev && !commitRE.MatchString(commit) {
		return false
	}
	for i := 1; i < 4; i++ {
		if len(a[i]) != len(b[i]) {
			return len(a[i]) > len(b[i])
		}
		if a[i] != b[i] {
			return a[i] > b[i]
		}
	}
	return dev
}

type Candidate struct {
	Version   string     `json:"version"`
	ReleaseID int64      `json:"releaseId"`
	AssetID   int64      `json:"assetId"`
	Size      int64      `json:"size"`
	Digest    string     `json:"digest"`
	Commit    string     `json:"commit"`
	Proof     *Signature `json:"-"`
	Notes     string     `json:"-"` // Catalog text only, excluded from the updater protocol.
	Published time.Time  `json:"-"` // Like Notes. The offer keeps both in catalogCandidate.
	history   *releaseHistory
}

func (c Candidate) Identity() ReleaseIdentity {
	return ReleaseIdentity{Version: c.Version, Commit: c.Commit, Archive: c.Digest, Size: c.Size}
}

func (c Candidate) validAsset() bool {
	return ValidVersion(c.Version) && c.ReleaseID > 0 && c.AssetID > 0 && c.Size > 0 && c.Size <= MaxAssetSize && digestRE.MatchString(c.Digest)
}

func (c Candidate) Valid() bool { return c.validAsset() && commitRE.MatchString(c.Commit) }

const releaseNotesLimit = 16 << 10

// ReleaseNote is display text from the listing, never evidence for an update.
type ReleaseNote struct {
	Version   string      `json:"version"`
	Published displayDate `json:"publishedAt,omitzero"`
	Notes     string      `json:"notes,omitempty"`
	Truncated bool        `json:"truncated,omitempty"`
}

type releaseHistory struct {
	Since   string        `json:"since"`             // installed at the last successful check
	Omitted string        `json:"omitted,omitempty"` // newest gap from the budget or a missing signature asset
	Earlier []ReleaseNote `json:"earlier,omitempty"`
}

type listedNote struct {
	ReleaseNote
	signedAsset bool
}

// Only the offer gets a tag lookup and authentication. For earlier notes use
// the same listing checks, including signature asset requirements under pins.
// The first occurrence of a version wins, as it does for the offer.
func (c *Candidate) collectNotes(installed string, list []listedNote) {
	const maxVersions, maxBytes = 32, 64 << 10
	h := &releaseHistory{Since: installed}
	left := maxBytes - len(releaseNotes(c.Notes))
	slices.SortStableFunc(list, func(a, b listedNote) int {
		if a.Version == b.Version {
			return 0
		}
		if Newer(a.Version, b.Version) {
			return -1
		}
		return 1
	})
	last := c.Version
	for _, n := range list {
		if n.Version == last {
			continue
		}
		last = n.Version
		unsigned := c.Proof != nil && !n.signedAsset
		if unsigned || len(h.Earlier) == maxVersions-1 || len(n.Notes) > left {
			if h.Omitted == "" {
				h.Omitted = n.Version
			}
			if unsigned {
				continue
			}
			break
		}
		h.Earlier = append(h.Earlier, n.ReleaseNote)
		left -= len(n.Notes)
	}
	if len(h.Earlier) > 0 || h.Omitted != "" {
		c.history = h
	}
}

// Bound display-only text independently of the size limit on a catalog page.
func releaseNotes(body string) string {
	body = strings.TrimSpace(body)
	if len(body) <= releaseNotesLimit {
		return body
	}
	return strings.ToValidUTF8(body[:releaseNotesLimit], "") + "\n[Release notes truncated]"
}

// releaseDate reads the publication date for display. A date that is missing or
// cannot be shown is no date; it never fails the check.
func releaseDate(text string) time.Time {
	t, err := time.Parse(time.RFC3339, text)
	if t = t.UTC(); err != nil || t.Year() < 2000 || t.Year() > 9999 {
		return time.Time{}
	}
	return t
}

// displayDate is a publication date inside a document that matters for other
// reasons. A value of any other kind is no date, never an unreadable document.
type displayDate struct{ time.Time }

func (d *displayDate) UnmarshalJSON(raw []byte) error {
	var text string
	_ = json.Unmarshal(raw, &text) // what is no text leaves it empty
	d.Time = releaseDate(text)
	return nil
}

type releaseAsset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"`
	State  string `json:"state"`
}

type release struct {
	ID         int64          `json:"id"`
	Tag        string         `json:"tag_name"`
	Body       string         `json:"body"`
	Published  displayDate    `json:"published_at"`
	Draft      bool           `json:"draft"`
	Prerelease bool           `json:"prerelease"`
	Assets     []releaseAsset `json:"assets"`
}

// setupScript is the command for a new server, which a release may carry
// beside the archive.
const setupScript = "get-vernimp.sh"

func (r release) candidate() (Candidate, releaseAsset, bool) {
	v, tagged := strings.CutPrefix(r.Tag, "v")
	if !tagged || r.Draft || r.Prerelease || len(r.Assets) < 1 || len(r.Assets) > 3 {
		return Candidate{}, releaseAsset{}, false
	}
	var a, s, setup releaseAsset
	for _, item := range r.Assets {
		switch {
		case item.Name == AssetName(v) && a.ID == 0:
			a = item
		case item.Name == SignatureName(v) && s.ID == 0:
			s = item
		case item.Name == setupScript && setup.ID == 0:
			// For new servers only. An update never downloads it.
			setup = item
		default:
			return Candidate{}, releaseAsset{}, false
		}
	}
	hash, ok := strings.CutPrefix(a.Digest, "sha256:")
	c := Candidate{Version: v, ReleaseID: r.ID, AssetID: a.ID, Size: a.Size, Digest: hash}
	return c, s, ok && a.State == "uploaded" && c.validAsset()
}

var (
	ErrSource  = errors.New("could not read the release source")
	ErrRelease = errors.New("release does not qualify for update")
	ErrAsset   = errors.New("asset did not match the release source size and SHA-256")
)

// RateLimit carries bounded retry timing only, never a response body or URL.
type RateLimit struct{ Wait time.Duration }

func (RateLimit) Error() string { return "the release source rate limited the check" }

// Keep unverified candidates out of the result while preserving release
// identity for the console's per-release security alert.
type releaseSignatureFailure struct {
	candidate Candidate
	cause     error
}

func (e releaseSignatureFailure) Error() string { return e.cause.Error() }
func (e releaseSignatureFailure) Unwrap() error { return e.cause }

type GitHub struct {
	repo string
	// anonymous drops any token for the public repository, so not even a
	// legacy stored credential is sent to GitHub.
	anonymous    bool
	clock        clock.Clock
	meta, assets *http.Client
	trust        func() (Trust, error)
}

func NewGitHub(repo string, clk clock.Clock, guard *netguard.Guard) (*GitHub, error) {
	if !ValidRepository(repo) {
		return nil, errors.New("invalid update repository")
	}
	meta := guard.Client(netguard.Policy{Hosts: []string{apiHost}, PublicOnly: true}, netguard.Options{
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now}, Timeout: 15 * time.Second,
	})
	hosts := append([]string{apiHost}, assetHosts...)
	assets := guard.Client(netguard.Policy{Hosts: hosts, PublicOnly: true}, netguard.Options{
		TLS: &tls.Config{MinVersion: tls.VersionTLS12, Time: clk.Now}, Timeout: 3 * time.Minute,
	})
	return newGitHub(repo, clk, meta, assets), nil
}

func newGitHub(repo string, clk clock.Clock, meta, assets *http.Client) *GitHub {
	meta.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	assets.CheckRedirect = assetRedirect
	return &GitHub{repo: repo, anonymous: IsPublicRepository(repo), clock: clk, meta: meta, assets: assets, trust: LoadTrust}
}

func assetRedirect(r *http.Request, via []*http.Request) error {
	// Signed asset URLs may be supplied by GitHub. Never propagate either a
	// bearer token or a prior signed URL in Referer, even between these hosts.
	r.Header.Del("Authorization")
	r.Header.Del("Referer")
	if len(via) > 3 || r.URL.Scheme != "https" || r.URL.User != nil || r.URL.Fragment != "" {
		return http.ErrUseLastResponse
	}
	for _, h := range assetHosts {
		if r.URL.Host == h {
			return nil
		}
	}
	return http.ErrUseLastResponse
}

func (g *GitHub) get(ctx context.Context, path, accept string, token vault.Secret, client *http.Client) (*http.Response, error) {
	if g.anonymous {
		token = vault.Secret{}
	}
	if !ValidToken(token) {
		return nil, ErrSource
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+apiHost+"/repos/"+g.repo+path, nil)
	if err != nil {
		return nil, ErrSource
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if !token.IsZero() {
		req.Header.Set("Authorization", "Bearer "+string(token.Reveal()))
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, ErrSource
	}
	if res.StatusCode == http.StatusOK {
		return res, nil
	}
	res.Body.Close()
	if res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusForbidden && (res.Header.Get("X-RateLimit-Remaining") == "0" || res.Header.Get("Retry-After") != "") {
		wait := time.Minute
		if n, err := strconv.ParseInt(res.Header.Get("Retry-After"), 10, 32); err == nil && n >= 0 {
			wait = time.Duration(n) * time.Second
		} else if n, err := strconv.ParseInt(res.Header.Get("X-RateLimit-Reset"), 10, 64); err == nil {
			wait = time.Unix(n, 0).Sub(g.clock.Now())
		}
		return nil, RateLimit{min(max(wait, time.Minute), 24*time.Hour)}
	}
	return nil, ErrSource
}

func (g *GitHub) json(ctx context.Context, path string, token vault.Secret, into any) error {
	res, err := g.get(ctx, path, "application/vnd.github+json", token, g.meta)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	const limit = 8 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, into) != nil {
		return ErrSource
	}
	return nil
}

func (g *GitHub) tagCommit(ctx context.Context, version string, token vault.Secret) (string, error) {
	// The commits endpoint resolves both lightweight and annotated tags to
	// their commit in one request. Qualify the name so it cannot name a branch.
	var c struct {
		SHA string `json:"sha"`
	}
	if err := g.json(ctx, "/commits/refs/tags/v"+version, token, &c); err != nil {
		return "", err
	}
	if !commitRE.MatchString(c.SHA) {
		return "", ErrRelease
	}
	return c.SHA, nil
}

// Latest reads up to five pages, refusing an incomplete list rather than
// silently reporting it as up to date. Pagination targets are constructed here.
func (g *GitHub) Latest(ctx context.Context, installed string, token vault.Secret) (*Candidate, error) {
	var newest *Candidate
	var signature releaseAsset
	var notes []listedNote
	for page := 1; page <= 5; page++ {
		var list []release
		if err := g.json(ctx, fmt.Sprintf("/releases?per_page=100&page=%d", page), token, &list); err != nil {
			return nil, err
		}
		if list == nil || len(list) > 100 {
			return nil, ErrSource
		}
		for _, r := range list {
			c, proof, ok := r.candidate()
			if !ok || !Newer(c.Version, installed) {
				continue
			}
			// Don't retain whole page bodies while reading the rest of the list.
			body := strings.Clone(releaseNotes(r.Body))
			_, signed := proof.signatureDigest(c)
			notes = append(notes, listedNote{ReleaseNote{c.Version, r.Published, body, len(body) > releaseNotesLimit}, signed})
			if newest == nil || Newer(c.Version, newest.Version) {
				c.Notes, c.Published = r.Body, r.Published.Time
				newest = &c
				signature = proof
			}
		}
		if len(list) < 100 {
			if newest == nil {
				return nil, nil
			}
			if err := g.authenticate(ctx, newest, signature, token); err != nil {
				if SignatureCause(err) != "" {
					return nil, releaseSignatureFailure{*newest, err}
				}
				return nil, err
			}
			newest.collectNotes(installed, notes)
			return newest, nil
		}
	}
	return nil, ErrSource
}

func (g *GitHub) Release(ctx context.Context, want string, id int64, token vault.Secret) (Candidate, error) {
	if !ValidVersion(want) || id <= 0 {
		return Candidate{}, ErrRelease
	}
	var r release
	if err := g.json(ctx, "/releases/"+strconv.FormatInt(id, 10), token, &r); err != nil {
		return Candidate{}, err
	}
	c, signature, ok := r.candidate()
	if !ok || c.ReleaseID != id || c.Version != want {
		return Candidate{}, ErrRelease
	}
	if err := g.authenticate(ctx, &c, signature, token); err != nil {
		return Candidate{}, err
	}
	return c, nil
}

func (a releaseAsset) signatureDigest(c Candidate) (string, bool) {
	hash, ok := strings.CutPrefix(a.Digest, "sha256:")
	return hash, ok && digestRE.MatchString(hash) && a.State == "uploaded" && a.ID > 0 &&
		a.ID != c.AssetID && a.Size > 0 && a.Size <= SignatureLimit
}

func (g *GitHub) authenticate(ctx context.Context, c *Candidate, asset releaseAsset, token vault.Secret) error {
	trust, err := g.trust()
	if err != nil {
		return ErrTrust
	}
	if !trust.Available() {
		c.Commit, err = g.tagCommit(ctx, c.Version, token)
		if err != nil {
			return err
		}
		return g.verifyCurrent(*c)
	}
	if asset.Name == "" {
		return ErrUnsigned
	}
	hash, ok := asset.signatureDigest(*c)
	if !ok {
		return ErrSignature
	}
	c.Commit, err = g.tagCommit(ctx, c.Version, token)
	if err != nil {
		return err
	}
	var body bytes.Buffer
	if err := g.download(ctx, asset.ID, asset.Size, hash, token, &body); err != nil {
		if errors.Is(err, ErrAsset) {
			return ErrSignature
		}
		return err
	}
	c.Proof, err = ParseSignature(body.Bytes())
	if err != nil {
		return err
	}
	return g.verifyCurrent(*c)
}

func (g *GitHub) verifyCurrent(c Candidate) error {
	trust, err := g.trust()
	if err != nil {
		return ErrTrust
	}
	if trust.Development() {
		return ErrDevelopmentTrust
	}
	return trust.VerifyMetadata(c.Identity(), c.Proof)
}

// Download checks the compressed size and digest before the caller opens tar.
// A failed call leaves incomplete bytes; the caller must not unpack them.
func (g *GitHub) Download(ctx context.Context, c Candidate, token vault.Secret, dst io.Writer) error {
	if !c.Valid() {
		return ErrRelease
	}
	return g.download(ctx, c.AssetID, c.Size, c.Digest, token, dst)
}

func (g *GitHub) download(ctx context.Context, id, size int64, digest string, token vault.Secret, dst io.Writer) error {
	res, err := g.get(ctx, "/releases/assets/"+strconv.FormatInt(id, 10), "application/octet-stream", token, g.assets)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.ContentLength >= 0 && res.ContentLength != size {
		return ErrAsset
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(dst, h), io.LimitReader(res.Body, size+1))
	if err != nil {
		return ErrSource
	}
	if n != size || fmt.Sprintf("%x", h.Sum(nil)) != digest {
		return ErrAsset
	}
	return nil
}
