// Package web supplies the console's bundled cause labels.
package web

import (
	"bytes"
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path"
	"strings"
	"time"
)

//go:embed static/causes/*.js
var causeFragments embed.FS

// MustCauseBundle assembles the embedded cause scripts at server startup. A
// broken embedded asset is a build defect, so the server refuses to start.
func MustCauseBundle() ([]byte, time.Time) {
	bundle, err := buildCauseBundle(causeFragments)
	if err != nil {
		panic(err)
	}
	return bundle, executableModTime()
}

// Like a file-backed script, the bundle uses the modification time of the
// file that contains it. A rebuild can replace the labels alone.
func executableModTime() time.Time {
	exe, err := os.Executable()
	if err != nil {
		return time.Time{}
	}
	info, err := os.Stat(exe)
	if err != nil {
		return time.Time{}
	}
	return info.ModTime()
}

func buildCauseBundle(root fs.FS) ([]byte, error) {
	const dir = "static/causes"
	entries, err := fs.ReadDir(root, dir) // sorted by name
	if err != nil {
		return nil, fmt.Errorf("console cause bundle: %w", err)
	}
	var bundle bytes.Buffer
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".js") {
			continue
		}
		fragment, err := fs.ReadFile(root, path.Join(dir, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("console cause bundle: %w", err)
		}
		bundle.Write(fragment)
	}
	return bundle.Bytes(), nil
}
