package web

import (
	"errors"
	"io/fs"
	"testing"
	"testing/fstest"
)

func TestCauseBundleUsesExactBytesInNameOrder(t *testing.T) {
	files := fstest.MapFS{
		"static/causes/z.js":        {Data: []byte("// z\r\n")},
		"static/causes/a.js":        {Data: []byte("// a\n")},
		"static/causes/a.txt":       {Data: []byte("ignore")},
		"static/causes/nested/b.js": {Data: []byte("ignore")},
		"static/any.js":             {Data: []byte("ignore")},
	}
	got, err := buildCauseBundle(files)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "// a\n// z\r\n" {
		t.Errorf("bundle = %q", got)
	}
}

func TestCauseBundleDiscardsPartialOutputOnReadFailure(t *testing.T) {
	files := unreadableFragment{fstest.MapFS{
		"static/causes/a.js": {Data: []byte("// a\n")},
		"static/causes/z.js": {Data: []byte("// z\n")},
	}}
	got, err := buildCauseBundle(files)
	if got != nil || !errors.Is(err, fs.ErrPermission) {
		t.Errorf("bundle = %q, err = %v; want no bundle and a permission error", got, err)
	}
}

type unreadableFragment struct{ fs.FS }

func (u unreadableFragment) Open(path string) (fs.File, error) {
	if path == "static/causes/z.js" {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrPermission}
	}
	return u.FS.Open(path)
}
