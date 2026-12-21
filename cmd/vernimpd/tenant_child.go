package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/app"
	"github.com/Rismondo-NET/VERNIMP/internal/logging"
)

var errTenantChild = errors.New("tenant service requires offline verification")

// The supervisor closes the request pipe after one canonical JSON line.
// The response pipe is private too. Neither pipe carries credentials. A
// response alone is not proof of success; the parent must also check exit
// status and the independently provisioned stop history before proceeding.
type tenantExit struct {
	Confirmed [32]byte
	Reload    bool
}

const maxTenantLaunch = 32768

func readTenantLaunch(r io.Reader) (app.TenantLaunch, error) {
	var zero, launch app.TenantLaunch
	body, err := io.ReadAll(io.LimitReader(r, maxTenantLaunch+1))
	if err != nil || len(body) > maxTenantLaunch || json.Unmarshal(body, &launch) != nil {
		return zero, errTenantChild
	}
	canonical, err := json.Marshal(launch)
	if err != nil || !bytes.Equal(body, append(canonical, '\n')) {
		return zero, errTenantChild
	}
	return launch, nil
}

func tenantPipes(ctx context.Context, config string, request, response *os.File) bool {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(config) || filepath.Clean(config) != config ||
		request == nil || response == nil || request == response {
		return false
	}
	for _, f := range []*os.File{request, response} {
		st, err := f.Stat()
		if err != nil || st.Mode()&os.ModeNamedPipe == 0 {
			return false
		}
	}
	return true
}

// Only the process supervisor owns these descriptors. This is separate
// from ordinary runWithListener, including its in-process reload loop.
func runTenantChild(ctx context.Context, config string, request, response *os.File, logs io.Writer, listen listenFunc) error {
	if logs == nil || listen == nil || !tenantPipes(ctx, config, request, response) {
		return errTenantChild
	}
	stop := context.AfterFunc(ctx, func() { _ = request.Close() })
	launch, err := readTenantLaunch(request)
	if !stop() || err != nil || ctx.Err() != nil {
		return errTenantChild
	}
	cfg, err := app.LoadConfig(config)
	if err != nil {
		return errTenantChild
	}
	opt := options(logging.New(logs, slog.LevelInfo))
	confirmed, reload, err := launch.Serve(ctx, cfg, opt, listen)
	if err != nil || confirmed == [32]byte{} || confirmed == launch.Previous {
		return errTenantChild
	}
	if json.NewEncoder(response).Encode(tenantExit{Confirmed: confirmed, Reload: reload}) != nil {
		return errTenantChild
	}
	return nil
}
