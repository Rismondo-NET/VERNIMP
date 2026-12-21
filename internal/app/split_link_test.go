package app

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLinkedFileAliases(t *testing.T) {
	t.Parallel()
	s, opt := splitSite(t, 2)
	base := filepath.Dir(s.cfg.Database)
	open := func(cells int) {
		t.Helper()
		a, err := New(t.Context(), s.cfg, opt)
		splitCheck(t, err)
		defer func() { splitCheck(t, a.Close()) }()
		if len(a.splitCells) != cells || a.API.SessionCell(t.Context(), "cell-000") == nil ||
			(a.API.SessionCell(t.Context(), "cell-001") == nil) != (cells == 1) {
			t.Fatal("wrong cells admitted")
		}
	}
	open(2)
	alias := filepath.Join(base, "alias.db")
	splitCheck(t, os.Link(filepath.Join(base, "tenants", "cell-001", "1", "cell.db"), alias))
	open(1)
	splitCheck(t, os.Remove(alias))
	splitCheck(t, os.Link(filepath.Join(base, "platform.db"), alias))
	if a, err := New(t.Context(), s.cfg, opt); a != nil || err == nil {
		if a != nil {
			splitCheck(t, a.Close())
		}
		t.Fatal("opened platform with another link")
	}
	splitCheck(t, os.Remove(alias))
	open(2)
}
