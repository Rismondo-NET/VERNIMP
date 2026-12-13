package approval

import (
	"context"
	"fmt"

	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

var ErrExportKeyMCP = fmt.Errorf("private key downloads require a person at the console: %w", authz.ErrRole)

func checkExportObjects(ctx context.Context, q store.Querier, objects []Ref) error {
	var certificate, version string
	for _, o := range objects {
		switch o.Type {
		case "certificate":
			certificate = o.ID
		case "version":
			version = o.ID
		}
	}
	if len(objects) != 2 || certificate == "" || version == "" {
		return invalid("key export must name the certificate and the exact version")
	}
	v, err := store.GetVersion(ctx, q, version)
	if err != nil {
		return err
	}
	if v.CertificateID != certificate {
		return invalid("the named version does not belong to the named certificate")
	}
	return nil
}
