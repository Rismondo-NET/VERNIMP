package workerchan

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/engine"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// ADCSDirectory reads the enrollment services and certificate templates that
// Active Directory publishes, with the computer account of the agent.
const ADCSDirectory = "adcs_directory"

const (
	directoryCAs          = 16
	directoryTemplates    = 200
	directoryCertificates = 32
	directoryCertificate  = 4096
)

// DirectoryResult is what an agent read from Active Directory. The names in it
// were written by others: they are bounded, and shown as text only.
type DirectoryResult struct {
	Authorities  []DirectoryCA       `json:"authorities"`
	Templates    []DirectoryTemplate `json:"templates"`
	Certificates [][]byte            `json:"certificates"`
	// LocalPairs are the pairs of adcs-operations.json, if the agent has one.
	LocalPairs []DirectoryPair `json:"local_pairs,omitempty"`
	// Truncated says that the directory holds more than was reported.
	Truncated bool `json:"truncated"`
}

type DirectoryPair struct {
	CAConfig string `json:"ca_config"`
	Template string `json:"template"`
	// Devices says that the pair has limits for SCEP and EST devices.
	Devices bool `json:"devices,omitempty"`
}

type DirectoryCA struct {
	Config string `json:"config"`
	Name   string `json:"name"`
	// Certificates are positions in DirectoryResult.Certificates.
	Certificates []int    `json:"certificates"`
	Templates    []string `json:"templates"`
}

// DirectoryTemplate keeps the directory's numbers as they are. The server
// decides what they mean, so an old agent does not fix that meaning.
type DirectoryTemplate struct {
	Name            string   `json:"name"`
	DisplayName     string   `json:"display_name"`
	Flags           int64    `json:"flags"`
	NameFlags       int64    `json:"name_flags"`
	EnrollmentFlags int64    `json:"enrollment_flags"`
	PrivateKeyFlags int64    `json:"private_key_flags"`
	Signatures      int64    `json:"signatures"`
	SchemaVersion   int64    `json:"schema_version"`
	MinKeySize      int64    `json:"min_key_size"`
	KeyAlgorithm    string   `json:"key_algorithm,omitempty"`
	KeyUsage        int64    `json:"key_usage"`
	Usages          []string `json:"usages"`
	ValiditySeconds int64    `json:"validity_seconds"`
	RenewalSeconds  int64    `json:"renewal_seconds"`
	// Enroll is yes, no or unknown for the computer account of the agent.
	Enroll string `json:"enroll"`
}

var (
	directoryOID       = regexp.MustCompile(`^[0-2](\.(0|[1-9][0-9]{0,9})){1,31}$`)
	directoryAlgorithm = regexp.MustCompile(`^([A-Za-z0-9_.:-]{1,64})?$`)
)

// directoryText accepts one line of visible text. Control and formatting
// characters could make a name look like another one.
func directoryText(s string, limit int) bool {
	if s == "" || len(s) > limit || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func (r DirectoryResult) valid() bool {
	if r.Authorities == nil || r.Templates == nil || r.Certificates == nil || len(r.Authorities) > directoryCAs ||
		len(r.Templates) > directoryTemplates || len(r.Certificates) > directoryCertificates || len(r.LocalPairs) > 32 {
		return false
	}
	for _, der := range r.Certificates {
		if len(der) == 0 || len(der) > directoryCertificate {
			return false
		}
	}
	for _, p := range r.LocalPairs {
		if !ValidEnrollmentPair(p.CAConfig, p.Template) {
			return false
		}
	}
	configs, names := map[string]bool{}, map[string]bool{}
	for _, ca := range r.Authorities {
		if configs[ca.Config] || !ValidEnrollmentPair(ca.Config, "template") || !directoryText(ca.Config, 510) || !directoryText(ca.Name, 256) ||
			len(ca.Certificates) > 8 || len(ca.Templates) > directoryTemplates {
			return false
		}
		configs[ca.Config] = true
		for _, i := range ca.Certificates {
			if i < 0 || i >= len(r.Certificates) {
				return false
			}
		}
		for _, name := range ca.Templates {
			if !directoryText(name, 256) {
				return false
			}
		}
	}
	for _, t := range r.Templates {
		if names[t.Name] || !directoryText(t.Name, 256) || !directoryText(t.DisplayName, 256) || t.Signatures < 0 || t.MinKeySize < 0 ||
			t.ValiditySeconds < 0 || t.RenewalSeconds < 0 || t.KeyUsage < 0 || t.KeyUsage > 0xffff || t.Usages == nil || len(t.Usages) > 32 ||
			!directoryAlgorithm.MatchString(t.KeyAlgorithm) || (t.Enroll != "yes" && t.Enroll != "no" && t.Enroll != "unknown") {
			return false
		}
		names[t.Name] = true
		for _, oid := range t.Usages {
			if len(oid) > 128 || !directoryOID.MatchString(oid) {
				return false
			}
		}
	}
	return true
}

// ErrDirectoryUnsupported means that the agent cannot read the directory. The
// CA and the template are then typed.
var ErrDirectoryUnsupported = errors.New("this agent cannot detect certificate authorities; update it, or enter the CA and template name")

const readParam = "read"

// SubmitDirectoryRead queues one read of the directory. It changes nothing on
// the host or in the directory, so it needs neither Deliver mode nor the local
// permission for certificate requests.
func (c *Channel) SubmitDirectoryRead(ctx context.Context, eng *engine.Engine, id, actor, requestKey string) (engine.Job, bool, error) {
	var j engine.Job
	var created bool
	err := c.DB.Tx(ctx, func(tx *sql.Tx) error {
		if err := ready(ctx, tx); err != nil {
			return err
		}
		h, err := get(ctx, tx, id)
		if err != nil {
			return err
		}
		if !h.active(c.Clock.Now()) || h.ConnectionID == "" {
			return ErrConflict
		}
		if h.BindingPlatform() != "windows" || h.ADCSPermission == "" {
			return ErrDirectoryUnsupported
		}
		key := InspectionKind + ":" + ADCSDirectory + ":" + id + ":" + requestKey
		if requestKey == "" {
			key += store.NewID("req")
		}
		j, created, err = eng.SubmitTx(ctx, tx, engine.JobSpec{Kind: InspectionKind, SubjectType: inspectionSubject, SubjectID: id, Actor: actor,
			IdempotencyKey: key, LockKey: inspectionSubject + ":" + id, Params: map[string]string{"connection": h.ConnectionID, readParam: ADCSDirectory}})
		return err
	})
	return j, created, err
}

// Directory returns the newest directory read of a host with its job and time,
// or nil without one.
func Directory(ctx context.Context, q store.Querier, hostID string) (job string, at time.Time, r *DirectoryResult, err error) {
	var ms int64
	var raw string
	err = q.QueryRowContext(ctx, `SELECT job_id,offered_ms,result FROM worker_operations WHERE host_id=? AND state='reported' AND reported_status='ok'
		AND json_extract(operation,'$.kind')=? ORDER BY rowid DESC LIMIT 1`, hostID, ADCSDirectory).Scan(&job, &ms, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return "", at, nil, nil
	}
	if err != nil {
		return "", at, nil, err
	}
	r = &DirectoryResult{}
	return job, store.T(ms), r, json.Unmarshal([]byte(raw), r)
}
