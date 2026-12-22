package app

import "golang.org/x/sys/unix"

func freeBytes(dir string) (uint64, error) {
	var stat unix.Statfs_t
	if err := unix.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return uint64(stat.Bavail) * uint64(stat.Bsize), nil
}

// splitScratch is where the isolated writer unpacks: it has an empty
// environment, so a TMPDIR of the service does not reach it.
func splitScratch() string { return "/tmp" }
