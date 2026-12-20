package instancelock

import (
	"os"
	"syscall"
)

func offlinePlain(st os.FileInfo) bool { return st.Mode()&os.ModeSymlink == 0 }

func offlineSingleLink(_ *os.File, st os.FileInfo) bool {
	data, ok := st.Sys().(*syscall.Stat_t)
	return ok && data.Nlink == 1
}
