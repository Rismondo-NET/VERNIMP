package fortios

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"slices"

	"github.com/Rismondo-NET/VERNIMP/internal/adapters"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

func held() error {
	return remote.Errorf(remote.Conflict, "fortios: keep the import until its exact identity and absence of references are confirmed")
}

// Independently check the CMDB and monitor. A missing q_ref is unknown.
// The administrative listener is not included in currently_using.
func (a *Adapter) ImportAbsent(ctx context.Context, t adapters.Target, name, fp string) (bool, error) {
	if !objectName.MatchString(name) || name != ObjectName(fp) || fp == "" || fingerprint(fp) != fp {
		return false, held()
	}
	// A root VDOM response alone cannot establish global coverage.
	rows, err := a.entries(ctx, t, bindingKind{field: "vdom-mode"}, "/api/v2/cmdb/system/global", false)
	if err != nil {
		return false, err
	}
	var mode string
	if len(rows) != 1 || json.Unmarshal(rows[0]["vdom-mode"], &mode) != nil || mode != "no-vdom" {
		return false, held()
	}
	var names []struct {
		Name string `json:"name"`
	}
	if err := call(ctx, t, http.MethodGet, localPath, url.Values{"format": {"name"}}, nil, &names, "confirm local object"); err != nil {
		return false, err
	}
	var monitor []struct {
		Name        string `json:"name"`
		Fingerprint string `json:"fingerprint"`
		Refs        *int   `json:"q_ref"`
	}
	if err := call(ctx, t, http.MethodGet, availablePath, nil, nil, &monitor, "confirm import references"); err != nil {
		return false, err
	}
	if len(names) == 0 || len(monitor) == 0 {
		return false, held()
	}
	count, matched := 0, 0
	for _, n := range names {
		if n.Name == "" {
			return false, held()
		}
		if n.Name == name {
			count++
		}
	}
	for _, o := range monitor {
		if o.Name == "" {
			return false, held()
		}
		if o.Name == name {
			matched++
			if fingerprint(o.Fingerprint) != fp || o.Refs == nil || *o.Refs != 0 {
				return false, held()
			}
		}
	}
	if count == 0 && matched == 0 {
		return true, nil
	}
	if count != 1 || matched != 1 {
		return false, held()
	}
	return false, nil
}

func (a *Adapter) RetireImport(ctx context.Context, t adapters.Target, name, fp string, gate func() error) error {
	absent, err := a.ImportAbsent(ctx, t, name, fp)
	if err != nil || absent {
		return err
	}
	inventory, err := a.inventory(ctx, t, true)
	if err != nil {
		return err
	}
	for _, selection := range inventory.Bindings {
		if slices.Contains(selection, name) {
			return held()
		}
	}
	var usage struct {
		References []json.RawMessage `json:"currently_using"`
	}
	query := url.Values{"q_path": {"vpn.certificate"}, "q_name": {"local"}, "mkey": {name}}
	if err := call(ctx, t, http.MethodGet, usagePath, query, nil, &usage, "confirm no remaining references"); err != nil {
		return err
	}
	if usage.References == nil || len(usage.References) != 0 || gate == nil {
		return held()
	}
	absent, err = a.ImportAbsent(ctx, t, name, fp)
	if err != nil || absent {
		return err
	}
	if err = gate(); err != nil {
		return err
	}
	// The next journaled step independently confirms absence.
	return write(ctx, t, http.MethodDelete, localPath+"/"+name, nil, "retire the superseded import")
}
