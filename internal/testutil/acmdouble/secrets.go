package acmdouble

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/clock"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

const (
	SecretARN  = "arn:aws:secretsmanager:" + Region + ":" + Account + ":secret:certificates/shop-aBc123"
	SecretHost = "secretsmanager." + Region + ".amazonaws.com"
)

type Secrets struct {
	Origins                   map[string]string
	Roots                     *x509.CertPool
	mu                        sync.Mutex
	clock                     clock.Clock
	versions                  map[string]vault.Secret
	current, previous, staged string
	fault                     string
	puts, moves               int
}

func StartSecrets(t *testing.T, clk clock.Clock) *Secrets {
	d := &Secrets{clock: clk, versions: map[string]vault.Secret{}, Roots: x509.NewCertPool()}
	s := httptest.NewTLSServer(http.HandlerFunc(d.handle))
	t.Cleanup(s.Close)
	d.Roots.AddCert(s.Certificate())
	d.Origins = map[string]string{SecretHost: s.URL, STSHost: s.URL}
	return d
}
func (d *Secrets) Fault(f string) { d.mu.Lock(); defer d.mu.Unlock(); d.fault = f }
func (d *Secrets) Seed(id string, value vault.Secret) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.versions[id] = value
	d.previous, d.current = d.current, id
}
func (d *Secrets) State() (string, string, int, int, int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.current, d.previous, len(d.versions), d.puts, d.moves
}

// DropChain selects an independent version of the current certificate without its chain.
func (d *Secrets) DropChain() string {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := "vernimp-" + strings.Repeat("b", 56)
	d.versions[id] = withoutChain(d.versions[d.current])
	d.previous, d.current = d.current, id
	return id
}

func withoutChain(value vault.Secret) vault.Secret {
	var v map[string]string
	_ = json.Unmarshal(value.Reveal(), &v)
	data, _ := json.Marshal(struct {
		Leaf  string `json:"tls.crt"`
		Chain string `json:"ca.crt"`
		Key   string `json:"tls.key"`
	}{v["tls.crt"], "", v["tls.key"]})
	return vault.NewSecret(data)
}

func (d *Secrets) handle(w http.ResponseWriter, r *http.Request) {
	d.mu.Lock()
	defer d.mu.Unlock()
	data, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	defer clear(data)
	if err != nil {
		errorResponse(w, 400, "InvalidParameterException")
		return
	}
	if r.Host == STSHost && validSignature(r, data, "sts", d.clock.Now(), base) && string(data) == "Action=GetCallerIdentity&Version=2011-06-15" {
		(&Double{}).sts(w, data, false)
		return
	}
	if !validSignature(r, data, "secretsmanager", d.clock.Now(), base) || r.Header.Get("Content-Type") != "application/x-amz-json-1.1" {
		errorResponse(w, 403, "InvalidSignatureException")
		return
	}
	bad := func() { errorResponse(w, 400, "InvalidParameterException") }
	var target struct{ SecretId string }
	if json.Unmarshal(data, &target) != nil || target.SecretId != SecretARN {
		bad()
		return
	}
	decode := func(v any) bool {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		return dec.Decode(v) == nil
	}
	if d.fault == "missing" {
		errorResponse(w, 400, "ResourceNotFoundException")
		return
	}
	if d.fault == "denied" {
		errorResponse(w, 400, "AccessDeniedException")
		return
	}
	if d.fault == "throttle" {
		errorResponse(w, 400, "ThrottlingException")
		return
	}
	labels := map[string][]string{}
	for s, id := range map[string]string{"AWSCURRENT": d.current, "AWSPREVIOUS": d.previous, "VERNIMP": d.staged} {
		if id != "" {
			labels[id] = append(labels[id], s)
		}
	}
	switch r.Header.Get("X-Amz-Target") {
	case "secretsmanager.DescribeSecret":
		if !decode(&target) {
			bad()
			return
		}
		if d.fault == "staleLabels" && d.staged != d.current {
			// Before the write, the current version carried the label.
			labels = map[string][]string{d.current: {"AWSCURRENT", "VERNIMP"}, d.staged: {}}
			if d.previous != "" {
				labels[d.previous] = []string{"AWSPREVIOUS"}
			}
		}
		out := map[string]any{"ARN": SecretARN, "VersionIdsToStages": labels}
		if d.fault == "deleted" {
			out["DeletedDate"] = d.clock.Now().Unix()
		}
		send(w, 200, out)
	case "secretsmanager.GetSecretValue":
		var in struct{ SecretId, VersionId, VersionStage string }
		if !decode(&in) || d.versions[in.VersionId].IsZero() || in.VersionStage != "" && !slices.Contains(labels[in.VersionId], in.VersionStage) {
			bad()
			return
		}
		if d.fault == "kms" {
			errorResponse(w, 400, "DecryptionFailure")
			return
		}
		if d.fault == "lag" && in.VersionId == d.staged {
			d.fault = ""
			errorResponse(w, 400, "ResourceNotFoundException")
			return
		}
		if d.fault == "gone" && in.VersionStage == "AWSPREVIOUS" {
			errorResponse(w, 400, "ResourceNotFoundException")
			return
		}
		out := map[string]any{"ARN": SecretARN, "VersionId": in.VersionId, "VersionStages": labels[in.VersionId]}
		if d.fault == "binary" {
			out["SecretBinary"] = []byte("binary")
		} else {
			out["SecretString"] = string(d.versions[in.VersionId].Reveal())
		}
		if d.fault == "wrongStage" || d.fault == "staleLabels" && in.VersionId == d.staged && in.VersionId != d.current {
			out["VersionStages"] = []string{"other"}
		}
		send(w, 200, out)
	case "secretsmanager.PutSecretValue":
		d.puts++
		var in struct {
			SecretId, ClientRequestToken, SecretString string
			VersionStages                              []string
		}
		if !decode(&in) || len(in.ClientRequestToken) < 32 || len(in.ClientRequestToken) > 64 || len(in.SecretString) == 0 || len(in.SecretString) > 65536 || !slices.Equal(in.VersionStages, []string{"VERNIMP"}) {
			bad()
			return
		}
		if d.fault == "encrypt" {
			errorResponse(w, 400, "EncryptionFailure")
			return
		}
		if d.fault == "before" {
			d.fault = ""
			panic(http.ErrAbortHandler)
		}
		id := in.ClientRequestToken
		if v, ok := d.versions[id]; ok {
			if string(v.Reveal()) != in.SecretString {
				errorResponse(w, 400, "ResourceExistsException")
				return
			}
		} else {
			d.versions[id] = vault.SecretString(in.SecretString)
			d.staged = id
			labels[id] = []string{"VERNIMP"}
			if d.current == "" {
				d.current = id
				labels[id] = append(labels[id], "AWSCURRENT")
			}
		}
		if d.fault == "after" {
			d.fault = ""
			panic(http.ErrAbortHandler)
		}
		send(w, 200, map[string]any{"ARN": SecretARN, "VersionId": id, "VersionStages": labels[id]})
	case "secretsmanager.UpdateSecretVersionStage":
		var in struct{ SecretId, VersionStage, RemoveFromVersionId, MoveToVersionId string }
		if d.fault == "race" {
			d.current = "another-writer"
		}
		if !decode(&in) || in.VersionStage != "AWSCURRENT" || in.RemoveFromVersionId != d.current || d.versions[in.MoveToVersionId].IsZero() {
			bad()
			return
		}
		d.moves++
		d.previous, d.current = d.current, in.MoveToVersionId
		if d.fault == "lostMove" {
			d.fault = ""
			panic(http.ErrAbortHandler)
		}
		send(w, 200, map[string]string{"ARN": SecretARN})
	default:
		bad()
	}
}

// Substitute selects an independent version of the same leaf after renewal.
// For a source substitution, first move back so the original is previous again.
func (d *Secrets) Substitute(source bool) string {
	d.mu.Lock()
	defer d.mu.Unlock()
	id := "vernimp-" + strings.Repeat("a", 56)
	if source {
		d.current, d.previous = d.previous, d.current
		d.versions[id] = d.versions[d.previous]
	} else {
		d.versions[id] = withoutChain(d.versions[d.previous])
	}
	d.previous, d.current = d.current, id
	return id
}
