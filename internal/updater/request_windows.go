package updater

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Rismondo-NET/VERNIMP/internal/updates"
	"golang.org/x/sys/windows"
)

// Windows cannot execute a managed update. Exercise the inbox contract on this
// platform too, with reparse-point and link-count checks on a file handle.
func consume(string, int) (*updates.Request, error) { return nil, errors.ErrUnsupported }

var errAbsent = errors.New("service-written file is absent")

func readOwned(string, string, int, int64, bool) ([]byte, error) { return nil, errors.ErrUnsupported }
func readOwnedBy(string, string, int, int, int64, bool) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
func removeOwned(string, string, int) error { return errors.ErrUnsupported }

func consumePortable(dir string) (*updates.Request, error) {
	name := filepath.Join(dir, updates.RequestFile)
	wide, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(wide, windows.GENERIC_READ, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(h), "request")
	defer f.Close()
	var st windows.ByHandleFileInformation
	valid := windows.GetFileInformationByHandle(h, &st) == nil && st.FileAttributes&(windows.FILE_ATTRIBUTE_REPARSE_POINT|windows.FILE_ATTRIBUTE_DIRECTORY) == 0 && st.NumberOfLinks == 1 && st.FileSizeHigh == 0 && st.FileSizeLow <= updates.MaxRequest
	if err = os.Remove(name); err != nil {
		return nil, err
	}
	if !valid {
		return nil, errors.New("unsafe update request file")
	}
	b, err := io.ReadAll(io.LimitReader(f, updates.MaxRequest+1))
	if err != nil {
		return nil, err
	}
	defer clear(b)
	r, err := updates.ParseRequest(b)
	if err != nil {
		return nil, err
	}
	return &r, nil
}
