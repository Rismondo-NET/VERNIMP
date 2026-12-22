package app

import (
	"errors"
	"os"
	"path/filepath"
)

// splitSpaceMargin stays free on a volume beside the copies of a conversion.
const splitSpaceMargin = 64 << 20

// splitSpaceFor reports whether dir has room for that many more bytes. It does
// not reserve them, and an unknown amount is not enough.
func splitSpaceFor(dir string, size int64) bool {
	free, err := freeBytes(dir)
	return err == nil && size >= 0 && free > splitSpaceMargin && uint64(size) <= free-splitSpaceMargin
}

// splitSpaceShort lists where a conversion of this database lacks space, with
// the bytes needed there. Beside the database it writes the staged copies, the
// backup and the write-ahead log at most. The rehearsal of the backup unpacks
// two copies in the temporary directory, which can be on the same volume.
func splitSpaceShort(database string, free func(string) (uint64, error)) (map[string]int64, error) {
	var size int64
	for _, suffix := range []string{"", ".audit-anchor", "-wal"} {
		info, err := os.Stat(database + suffix)
		if err != nil {
			if suffix == "-wal" && errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, err
		}
		size += info.Size()
	}
	ledger, ok := splitLedgerFile(database)
	if !ok {
		return nil, errSplitClosed
	}
	if ledger != nil {
		size += ledger.Size()
	}
	short := map[string]int64{}
	for _, at := range []struct {
		dir  string
		need int64
	}{{splitScratch(), 2*size + splitSpaceMargin}, {filepath.Dir(database), 4*size + splitSpaceMargin}} {
		if have, err := free(at.dir); err != nil || have < uint64(at.need) {
			short[at.dir] = at.need
		}
	}
	return short, nil
}
