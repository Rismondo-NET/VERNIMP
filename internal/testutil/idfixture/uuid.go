// Package idfixture supplies synthetic directory identifiers for tests.
package idfixture

import (
	"encoding/binary"
	"fmt"
)

// UUID returns a lowercase UUID ordered by n. Zero denotes the nil UUID.
// Nonzero IDs include letters so case-sensitive validation can be exercised.
func UUID(n uint32) string {
	var id [16]byte
	if n != 0 {
		id[6], id[8] = 0x40, 0x80
		id[10], id[11] = 0xfe, 0xed
		binary.BigEndian.PutUint32(id[12:], n)
	}
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
