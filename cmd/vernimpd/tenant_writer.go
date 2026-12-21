package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"os"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/clock"
)

// The private launch header precedes the proposal on the same pipe. It
// contains no credential. Re-read the service configuration independently
// and reject a different database or key location before opening either.
type writerHeader struct {
	Launch                       app.TenantLaunch
	Database, KeyFile, AttemptID string
}

func (h writerHeader) frame() ([]byte, error) {
	if h.Launch.Version != version || h.Launch.First == "" || h.Launch.Previous != [32]byte{} ||
		h.Launch.Enrollment == [32]byte{} || h.AttemptID == "" || h.Database == "" || h.KeyFile == "" {
		return nil, errTenantChild
	}
	raw, err := json.Marshal(h)
	var decoded writerHeader
	if err != nil || len(raw) >= maxTenantLaunch || json.Unmarshal(raw, &decoded) != nil || decoded != h {
		return nil, errTenantChild
	}
	return append(raw, '\n'), nil
}

func readWriterHeader(r *bufio.Reader) (writerHeader, error) {
	line, err := r.ReadSlice('\n')
	var h writerHeader
	if err != nil || len(line) > maxTenantLaunch || json.Unmarshal(line, &h) != nil {
		return writerHeader{}, errTenantChild
	}
	canonical, err := h.frame()
	if err != nil || !bytes.Equal(canonical, line) {
		return writerHeader{}, errTenantChild
	}
	return h, nil
}

func (h writerHeader) load(path string) (app.Config, error) {
	cfg, err := app.LoadConfig(path)
	// The child has an empty environment. Derive the only admissible
	// installed writer credential from its command and config, not h.
	if err == nil && path == tenantConfigPath {
		cfg, err = cfg.WithTenantCredential(app.TenantPrepareKey)
	}
	if err != nil || cfg.Database != h.Database || cfg.KEKFile != h.KeyFile {
		return app.Config{}, errTenantChild
	}
	return cfg, nil
}

func runTenantWriter(ctx context.Context, config string, request, response *os.File, clk clock.Clock) error {
	if clk == nil || !tenantPipes(ctx, config, request, response) {
		return errTenantChild
	}
	stop := context.AfterFunc(ctx, func() {
		_ = request.Close()
		_ = response.Close()
	})
	defer stop()
	r := bufio.NewReaderSize(request, maxTenantLaunch)
	h, err := readWriterHeader(r)
	if err != nil || ctx.Err() != nil {
		return errTenantChild
	}
	cfg, err := h.load(config)
	if err != nil ||
		h.Launch.WriteConversion(ctx, cfg, clk, version, h.AttemptID, r, response) != nil || ctx.Err() != nil {
		return errTenantChild
	}
	return nil
}
