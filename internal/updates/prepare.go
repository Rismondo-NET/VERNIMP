package updates

import "errors"

var (
	ErrManifestUnreadable = errors.New("release manifest could not be read or decoded")
	ErrManifestSchema     = errors.New("release manifest schema is unsupported")
	ErrPrepareToken       = errors.New("release credential could not be read safely")
	ErrPrepareStaging     = errors.New("release staging files could not be prepared")
	ErrPrepareContents    = errors.New("release archive or installed file inventory was invalid")
)

const (
	PrepareFailed      = "update_prepare_failed"
	PrepareInterrupted = "update_prepare_interrupted"
	ManifestUnreadable = "update_manifest_unreadable"
	ManifestSchema     = "update_manifest_schema_unsupported"
	DigestMismatch     = "update_digest_mismatch"
	PrepareToken       = "update_prepare_token_unavailable"
	PrepareStaging     = "update_prepare_staging_failed"
	PrepareContents    = "update_prepare_contents_invalid"
	PrepareSource      = "update_prepare_source_unavailable"
	PrepareRelease     = "update_prepare_release_changed"
)

// PrepareCause maps only known error types to fixed status codes. The
// underlying error, which may contain a local path or remote input, stays out
// of the journal, API and audit records.
func PrepareCause(err error) string {
	if code := SignatureCause(err); code != "" {
		return code
	}
	var limited RateLimit
	switch {
	case errors.Is(err, ErrDevelopmentTrust):
		return DevelopmentTrust
	case errors.Is(err, ErrManifestUnreadable):
		return ManifestUnreadable
	case errors.Is(err, ErrManifestSchema):
		return ManifestSchema
	case errors.Is(err, ErrAsset):
		return DigestMismatch
	case errors.Is(err, ErrPrepareToken):
		return PrepareToken
	case errors.Is(err, ErrPrepareStaging):
		return PrepareStaging
	case errors.Is(err, ErrPrepareContents):
		return PrepareContents
	case errors.Is(err, ErrSource), errors.As(err, &limited):
		return PrepareSource
	case errors.Is(err, ErrRelease):
		return PrepareRelease
	default:
		return PrepareFailed
	}
}

func prepareFailure(code string) bool {
	switch code {
	case PrepareFailed, PrepareInterrupted, ManifestUnreadable, ManifestSchema, DigestMismatch,
		PrepareToken, PrepareStaging, PrepareContents, PrepareSource, PrepareRelease, DevelopmentTrust:
		return true
	default:
		return signatureCause(code)
	}
}
