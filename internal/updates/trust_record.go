package updates

import "io"

// Only tests substitute the owner of their temporary trust tree.
var trustedOwner uint32 // uid 0

func trustedOwnership(uid, mode uint32) bool {
	return uid == trustedOwner && mode&0o022 == 0
}

func validTrustRecord(uid, mode uint32, links uint64, size int64, regular bool) bool {
	return trustedOwnership(uid, mode) && regular && links == 1 && size >= 1 && size <= SignatureLimit
}

func readTrustRecord(f io.Reader, size int64) ([]byte, error) {
	raw, err := io.ReadAll(io.LimitReader(f, SignatureLimit+1))
	if err != nil || len(raw) != int(size) {
		return nil, ErrTrust
	}
	return raw, nil
}
