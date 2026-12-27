package monitor

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"unicode/utf8"

	"github.com/Rismondo-NET/VERNIMP/internal/approval"
	"github.com/Rismondo-NET/VERNIMP/internal/audit"
	"github.com/Rismondo-NET/VERNIMP/internal/authz"
	"github.com/Rismondo-NET/VERNIMP/internal/keystore"
	"github.com/Rismondo-NET/VERNIMP/internal/pki"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
	"github.com/Rismondo-NET/VERNIMP/internal/vault"
)

type ExportOptions struct {
	Format string `json:"format"`
	Legacy bool   `json:"legacy"`
}

func (o ExportOptions) Private() bool { return o.Format == "key" || o.Format == "pfx" }

func (o ExportOptions) Validate() error {
	switch o.Format {
	case "certificate", "chain", "fullchain", "key", "der", "pfx":
	default:
		return invalid("choose certificate, chain, fullchain, key, der or pfx")
	}
	if o.Legacy && o.Format != "pfx" {
		return invalid("legacy encryption applies only to PKCS#12")
	}
	return nil
}

type Artifact struct {
	Data              []byte
	Filename          string
	ContentType       string
	GeneratedPassword vault.Secret
}

func (a *Artifact) Zero() {
	clear(a.Data)
	a.GeneratedPassword.Zero()
}

func (s *Service) ExportScope(ctx context.Context, q store.Querier, certificateID, versionID string) (approval.Scope, error) {
	if err := checkExportable(ctx, q, certificateID); err != nil {
		return approval.Scope{}, err // before anybody approves it
	}
	_, scope, err := s.exportScope(ctx, q, certificateID, versionID)
	return scope, err
}

func (s *Service) exportScope(ctx context.Context, q store.Querier, certificateID, versionID string) (store.Version, approval.Scope, error) {
	v, err := store.GetVersion(ctx, q, versionID)
	if err != nil {
		return v, approval.Scope{}, err
	}
	if v.CertificateID != certificateID {
		return v, approval.Scope{}, store.ErrNotFound
	}
	c, err := store.GetCertificate(ctx, q, certificateID)
	sc := approval.Scope{Action: approval.ActionExportKey, Certificate: c.ID, Version: v.ID, CAProfile: c.CAProfileID}
	if err != nil {
		return v, sc, err
	}
	ca, err := store.GetCAProfile(ctx, q, c.CAProfileID)
	if err != nil || ca.Source != store.CASourceManual {
		return v, sc, err
	}
	env, err := s.Environments.ManualVersionEnvironment(ctx, q, v)
	sc.CAProduction = env != c.Environment
	return v, sc, err
}

func (s *Service) Export(ctx context.Context, actor, certificateID, versionID string, opt ExportOptions, password vault.Secret, confirm func(context.Context) (context.Context, error)) (Artifact, error) {
	var out Artifact
	if err := opt.Validate(); err != nil {
		return out, err
	}
	if opt.Format != "pfx" && !password.IsZero() {
		return out, invalid("a bundle password applies only to PKCS#12")
	}
	if password.Len() > 128 || !utf8.Valid(password.Reveal()) {
		return out, invalid("the PKCS#12 password must be valid UTF-8 and at most 128 bytes")
	}
	if !password.IsZero() && utf8.RuneCount(password.Reveal()) < 16 {
		return out, invalid("the PKCS#12 password must be at least 16 characters")
	}
	if opt.Private() {
		if approval.IsMCP(ctx) {
			return out, approval.ErrExportKeyMCP
		}
		if err := checkExportable(ctx, s.DB.SQL(), certificateID); err != nil {
			return out, err // before anybody confirms it
		}
		if confirm == nil {
			return out, errors.New("key export requires re-authentication")
		}
		confirmed, err := confirm(ctx)
		if err != nil {
			return out, err
		}
		ctx = confirmed
	}
	err := s.DB.Tx(ctx, func(tx *sql.Tx) error {
		v, sc, err := s.exportScope(ctx, tx, certificateID, versionID)
		if err != nil {
			return err
		}
		if held, err := store.VersionUnreleased(ctx, tx, v.ID); err != nil {
			return err
		} else if held {
			return invalid("VERNIMP has not released this certificate to its device, so nobody can download it. If it shows as withheld, decide whether to revoke it")
		}
		id := store.NewID("download")
		var grant string
		if opt.Private() {
			if blocked, err := store.VersionDeliveryBlocked(ctx, tx, v.ID); err != nil {
				return err
			} else if blocked {
				return invalid("private delivery is blocked for versions withdrawn for revocation or with a leaked key")
			}
			if err := approval.CheckConfirmation(ctx, tx); err != nil {
				return err
			}
			if err := checkExportUser(ctx, tx, actor); err != nil {
				return err
			}
			if err := checkExportable(ctx, tx, certificateID); err != nil {
				return err
			}
			grant, err = s.Approvals.Admit(ctx, tx, sc, actor, id)
			if err != nil {
				return err
			}
		}
		out, err = s.encode(ctx, tx, v, opt, password)
		if err != nil {
			return err
		}
		detail := map[string]any{"download": id, "version": versionID, "format": opt.Format, "legacy": opt.Legacy, "approval": grant}
		approval.ConfirmationDetail(ctx, detail)
		return s.Audit.AppendTx(ctx, tx, audit.Event{Actor: actor, Action: "version.downloaded", ObjectType: "certificate", ObjectID: certificateID, Detail: detail})
	})
	if err != nil {
		out.Zero()
		return Artifact{}, err
	}
	return out, nil
}

// checkExportable refuses the download of a private key that is not here, or
// that devices enroll with.
func checkExportable(ctx context.Context, q store.Querier, certificateID string) error {
	custody, err := store.CertificateKeyCustody(ctx, q, certificateID)
	if err != nil {
		return err
	}
	if custody.Here() {
		why, err := store.RegistrationKeyStays(ctx, q, certificateID)
		if err == nil && why != "" {
			err = invalid(why)
		}
		return err
	}
	if custody.ConnectionID != "" {
		return invalid("the private key was made on the computer that uses it and cannot be downloaded")
	}
	return invalid("whoever requested this certificate has its private key. It cannot be downloaded here")
}

func checkExportUser(ctx context.Context, tx *sql.Tx, id string) error {
	user, err := store.GetUser(ctx, tx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && (user.Disabled || !authz.Allow(authz.Role(user.Role), authz.Manage))) {
		return authz.ErrRole
	}
	return err
}

func (s *Service) encode(ctx context.Context, tx *sql.Tx, v store.Version, opt ExportOptions, password vault.Secret) (Artifact, error) {
	out := Artifact{Filename: v.ID + "-" + opt.Format + ".pem", ContentType: "application/x-pem-file"}
	switch opt.Format {
	case "certificate":
		out.Data = []byte(v.LeafPEM)
	case "chain":
		out.Data = []byte(v.ChainPEM)
	case "fullchain":
		out.Data = []byte(v.LeafPEM + v.ChainPEM)
	case "der":
		b, err := pki.ParseBundle([]byte(v.LeafPEM))
		if err != nil {
			return out, err
		}
		out.Data, out.Filename, out.ContentType = b.Leaf.Raw, v.ID+".der", "application/pkix-cert"
	case "key", "pfx":
		keyPEM, err := s.Keys.Get(ctx, tx, v.KeySecretID, v.OrderID, keystore.PurposeCertificateKey)
		if err != nil {
			return out, err
		}
		defer keyPEM.Zero()
		if opt.Format == "key" {
			out.Data = append([]byte(nil), keyPEM.Reveal()...)
			return out, nil
		}
		key, err := pki.ParsePKCS8(keyPEM)
		if err != nil {
			return out, err
		}
		b, err := pki.ParseBundle([]byte(v.LeafPEM + v.ChainPEM))
		if err != nil {
			return out, err
		}
		if password.IsZero() {
			var random [24]byte
			_, _ = rand.Read(random[:])
			value := base64.RawURLEncoding.AppendEncode(nil, random[:])
			clear(random[:])
			out.GeneratedPassword = vault.NewSecret(value)
			clear(value)
			password = out.GeneratedPassword
		}
		mode := pki.PFXModern
		if opt.Legacy {
			mode = pki.PFXCompatible
		}
		out.Data, err = pki.EncodeExportPFX(key, b, password, mode)
		if err != nil {
			return out, invalid("PKCS#12 encoding failed for this certificate or password")
		}
		out.Filename, out.ContentType = v.ID+".pfx", "application/x-pkcs12"
	}
	return out, nil
}
