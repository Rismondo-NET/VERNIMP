// Package edge is the only runtime bridge from platform authentication to a cell.
package edge

import (
	"context"

	"github.com/Rismondo-NET/VERNIMP/internal/httpapi"
	"github.com/Rismondo-NET/VERNIMP/internal/tenancy"
)

// Sessions accepts only the result of platform session authentication. Never
// infer a tenant from a path, a header, a body or the number of healthy cells.
func Sessions(r *tenancy.Registry) func(context.Context, string) *httpapi.Server {
	return func(ctx context.Context, id string) *httpapi.Server {
		if ctx.Err() != nil || id == "" || id == string(tenancy.Combined) {
			return nil
		}
		c, err := r.Resolve(tenancy.TenantID(id))
		if err != nil {
			return nil
		}
		return c.API
	}
}
