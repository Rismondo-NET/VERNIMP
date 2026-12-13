package adapters

import "context"

// ImportRetirer is optional. Only the exact named leaf may be removed.
// An implementation must check references across the entire device, including
// unmanaged owners and scopes. Missing coverage or ambiguous identity is an
// error. ImportAbsent may return false, nil only for the exact object with
// zero reported references. Recovery then repeats all preconditions before
// any write. A positive absence result completes recovery without a write.
type ImportRetirer interface {
	ImportAbsent(context.Context, Target, string, string) (bool, error)
	RetireImport(context.Context, Target, string, string, func() error) error
}
