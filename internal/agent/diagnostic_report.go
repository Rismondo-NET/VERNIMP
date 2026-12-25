package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/Rismondo-NET/VERNIMP/internal/requesttrack"
	"github.com/Rismondo-NET/VERNIMP/internal/workerchan"
)

const inventoryLimit = 131072

type diagnosticBuffer struct{ buf bytes.Buffer }

func (b *diagnosticBuffer) Write(p []byte) (int, error) {
	if len(p) > inventoryLimit-b.buf.Len() {
		return 0, errors.New("inspection exceeds the report limit")
	}
	return b.buf.Write(p)
}

// Accept only an inventory. Never print raw PowerShell errors, wire data
// or fields from the worker's state. Quote all text from the machine.
func localReport(raw []byte) (string, error) {
	r, err := decodeInventory(raw)
	if err != nil {
		return "", err
	}
	return r.report(), nil
}

type localInventory struct {
	Certificates []struct {
		Fingerprint string
		Expires     time.Time `json:"not_after"`
		Details     struct {
			Name, Issuer string
			Friendly     string   `json:"friendly_name"`
			CN           string   `json:"common_name"`
			DNS          []string `json:"dns_names"`
			More         bool     `json:"more_dns_names"`
		}
	}
	Bindings  []struct{}
	Discovery struct {
		Coverage map[string]string
		Uses     []requesttrack.Use
		Services []localService
	}
}

// localService is a service of the catalogue in worker/windows/Services.ps1.
type localService struct {
	Service, State string
	Uses           []localUse
}

type localUse struct {
	Place, Fingerprint, Note string
	Expires                  time.Time `json:"not_after"`
	Policy, Manual, Names    string
}

func decodeInventory(raw []byte) (localInventory, error) {
	var r localInventory
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if len(raw) > inventoryLimit || dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF || r.Certificates == nil || len(r.Bindings) != 0 || r.Discovery.Coverage["personal_store"] == "" || r.Discovery.Uses == nil {
		return localInventory{}, errors.New("the inspection did not return a valid local inventory")
	}
	// Place becomes the exact name of a policy, not the label that a server gets.
	for _, s := range r.Discovery.Services {
		for i := range s.Uses {
			s.Uses[i].Place = workerchan.PolicyPlace(s.Uses[i].Place, s.Uses[i].Policy)
		}
	}
	return r, nil
}

func (r localInventory) report() string {
	var out strings.Builder
	fmt.Fprintf(&out, "\nInstalled certificates (%d) · local inspection only\n", len(r.Certificates))
	leaf := make(map[string]int)
	for i, cert := range r.Certificates {
		d := cert.Details
		if cert.Fingerprint != "" {
			leaf[cert.Fingerprint] = i + 1
		}
		label := d.Friendly
		if label == "" {
			label = d.CN
		}
		if label == "" {
			label = d.Name
		}
		if label == "" && len(d.DNS) > 0 {
			label = d.DNS[0]
		}
		if label == "" {
			label = "Unnamed certificate"
		}
		fmt.Fprintf(&out, "\n[%d] %q\n", i+1, label)
		for _, use := range r.Discovery.Uses {
			if cert.Fingerprint != "" && use.Fingerprint == cert.Fingerprint {
				fmt.Fprintf(&out, "    Used by        %q  %q\n", use.Provider, use.Place)
			}
		}
		fmt.Fprintf(&out, "    SHA-256        %q\n", cert.Fingerprint)
		if d.Friendly != "" {
			fmt.Fprintf(&out, "    Friendly name  %q\n", d.Friendly)
		}
		if d.CN != "" {
			fmt.Fprintf(&out, "    CN             %q\n", d.CN)
		} else if d.Name != "" {
			fmt.Fprintf(&out, "    Subject        %q\n", d.Name)
		}
		if len(d.DNS) > 0 {
			fmt.Fprintf(&out, "    DNS SAN        %q", strings.Join(d.DNS, ", "))
			if d.More {
				out.WriteString(" (partial list)")
			}
			out.WriteByte('\n')
		}
		if d.Issuer != "" {
			fmt.Fprintf(&out, "    Issuer         %q\n", d.Issuer)
		}
		fmt.Fprintf(&out, "    Expires        %s\n", cert.Expires.UTC().Format(time.RFC3339))
	}
	fmt.Fprintf(&out, "\nBindings and local observations (%d)\n", len(r.Discovery.Uses))
	for _, use := range r.Discovery.Uses {
		fmt.Fprintf(&out, "  %q  %q  ", use.Provider, use.Place)
		if id := leaf[use.Fingerprint]; id != 0 {
			fmt.Fprintf(&out, "certificate [%d]", id)
		} else if use.Fingerprint != "" {
			fmt.Fprintf(&out, "SHA-256 %q", use.Fingerprint)
		} else {
			out.WriteString("no leaf identified")
		}
		if use.Shared {
			out.WriteString(" (shared)")
		}
		out.WriteByte('\n')
	}
	if r.Discovery.Services != nil {
		fmt.Fprintf(&out, "\nOther services with certificates (%d)\n", len(r.Discovery.Services))
	}
	for _, service := range r.Discovery.Services {
		fmt.Fprintf(&out, "  %q  %q\n", service.Service, service.State)
		for _, use := range service.Uses {
			fmt.Fprintf(&out, "    %q  ", use.Place)
			if id := leaf[use.Fingerprint]; id != 0 {
				fmt.Fprintf(&out, "certificate [%d]", id)
			} else if use.Fingerprint != "" {
				fmt.Fprintf(&out, "SHA-256 %q", use.Fingerprint)
			} else if use.Names != "" {
				fmt.Fprintf(&out, "names %q", use.Names)
			} else {
				fmt.Fprintf(&out, "no leaf identified %q", use.Note)
			}
			if !use.Expires.IsZero() {
				fmt.Fprintf(&out, "  expires %s", use.Expires.UTC().Format(time.RFC3339))
			}
			out.WriteByte('\n')
		}
	}
	out.WriteString("\nInspection coverage\n")
	keys := make([]string, 0, len(r.Discovery.Coverage))
	for key := range r.Discovery.Coverage {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		fmt.Fprintf(&out, "  %q  %q\n", key, r.Discovery.Coverage[key])
	}
	out.WriteString("Only the server's live check verifies what a remote client sees.\n")
	return out.String()
}
