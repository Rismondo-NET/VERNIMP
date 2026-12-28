package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

var ErrSettingsChanged = errors.New("Someone else changed these settings. Review the changes before saving again.")

// EditRevision identifies the editable part of a stored object. For credentials
// include only the ID of the replacement record, never the secret itself.
func EditRevision(id string, fields ...any) string {
	sum := sha256.Sum256([]byte(JSONString([]any{id, fields})))
	return hex.EncodeToString(sum[:])
}
