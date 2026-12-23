package backup

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
)

// ErrUnfinished is wrapped by the refusal to use a directory in which a restore
// stopped before the database was in place.
var ErrUnfinished = errors.New("backup: unfinished restore")

// RestoreCommand is how an administrator restores a lost server.
const RestoreCommand = "/opt/vernimp/current/vernimp-installer restore --archive FILE"

// stagePrefix names the folder in which a restore of this database prepares its
// files. It is made while neither the database nor its audit anchor exists and
// removed at the end of the restore. So a folder that is still there under the
// instance lock belongs to a restore that was interrupted, and an anchor
// without a database is the one of that restore.
func stagePrefix(database string) string {
	return ".vernimp-restore-" + filepath.Base(database) + "-"
}

func leftStages(database string) ([]string, error) {
	dir := filepath.Dir(database)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	var left []string
	for _, e := range entries {
		random, ok := strings.CutPrefix(e.Name(), stagePrefix(database))
		if !ok || random == "" || strings.Trim(random, "0123456789") != "" || !e.IsDir() {
			continue
		}
		if st, err := e.Info(); err == nil && madeByRestore(st) {
			left = append(left, filepath.Join(dir, e.Name()))
		}
	}
	return left, err
}

// AfterInterruptedRestore is for a start that holds the instance lock. It
// removes what an interrupted restore left beside a complete database. Without
// the database it returns ErrUnfinished, because the start would make an empty
// one, and changes nothing.
func AfterInterruptedRestore(database string) error {
	left, err := leftStages(database)
	if err != nil || len(left) == 0 {
		return err
	}
	if _, err := os.Lstat(database); errors.Is(err, os.ErrNotExist) {
		return wrap("restore_unfinished", "a restore of this database has not finished, so there is no database yet. If no restore is running, run the same restore command again. It replaces what the interrupted one left", ErrUnfinished)
	}
	return removeStages(left)
}

func removeStages(left []string) error {
	var errs []error
	for _, stage := range left {
		errs = append(errs, os.RemoveAll(stage))
	}
	return errors.Join(errs...)
}
