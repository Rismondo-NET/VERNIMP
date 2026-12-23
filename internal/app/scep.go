package app

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"net/http"

	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

const scepRoute = store.RouteSCEPProfile

// enableCellSCEP starts SCEP in one tenant cell. The platform index names the
// tenant of a profile by the digest of its ID and never holds the profile.
func (a *App) enableCellSCEP(ctx context.Context, b *App, tenant, origin string, grantWarningDays int) error {
	db, clk := a.Platform.DB, b.Service.Clock
	publish := func(ctx context.Context, profiles ...string) error {
		return db.Tx(ctx, func(tx *sql.Tx) error {
			for _, id := range profiles {
				digest := sha256.Sum256([]byte(id))
				if owner, err := store.LookupTenantRoute(ctx, tx, scepRoute, digest); err == nil {
					if owner != tenant {
						return store.ErrConflict
					}
					continue
				} else if !errors.Is(err, store.ErrNotFound) {
					return err
				}
				if err := store.CreateTenantRoute(ctx, tx, store.TenantRoute{Kind: scepRoute, Digest: digest, TenantID: tenant, Created: clk.Now()}); err != nil {
					return err
				}
			}
			return nil
		})
	}
	withdraw := func(ctx context.Context, id string) error {
		return db.Tx(ctx, func(tx *sql.Tx) error {
			return store.DeleteTenantRoute(ctx, tx, tenant, scepRoute, sha256.Sum256([]byte(id)))
		})
	}
	if err := b.Service.EnableSCEP(origin, grantWarningDays, func(ctx context.Context, id string) error { return publish(ctx, id) }, withdraw); err != nil {
		return err
	}
	b.API.SCEP = b.Service.SCEP
	// A converted or restored cell brings profiles the index does not know yet.
	profiles, err := store.SCEPProfileIDs(ctx, b.DB.SQL())
	if err != nil || len(profiles) == 0 {
		return err
	}
	return publish(ctx, profiles...)
}

// maxPlainEnrollment bounds a whole SCEP request without TLS: the largest
// message, or the same message as an escaped query.
const maxPlainEnrollment = 128 << 10

// plainEnrollment answers a SCEP request without TLS when its profile allows
// that. nil leaves the request to the redirect.
func (a *App) plainEnrollment(r *http.Request) *http.Response {
	server := a.API.SCEPFor(r)
	if server == nil || !server.AllowsPlain(r.Context(), r.URL) {
		return nil
	}
	w := &bufferedResponse{header: http.Header{}, status: http.StatusOK}
	w.header.Set("X-Content-Type-Options", "nosniff")
	server.ServeHTTP(w, r)
	return &http.Response{StatusCode: w.status, ProtoMajor: 1, ProtoMinor: 1, Close: true, Request: r, Header: w.header,
		ContentLength: int64(w.body.Len()), Body: io.NopCloser(&w.body)}
}

type bufferedResponse struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (w *bufferedResponse) Header() http.Header         { return w.header }
func (w *bufferedResponse) WriteHeader(status int)      { w.status = status }
func (w *bufferedResponse) Write(p []byte) (int, error) { return w.body.Write(p) }
