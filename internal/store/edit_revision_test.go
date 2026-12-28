package store

import "testing"

func TestEditRevision(t *testing.T) {
	a := EditRevision("channel", map[string]string{"url": "record1", "token": "record2"})
	if a != EditRevision("channel", map[string]string{"token": "record2", "url": "record1"}) {
		t.Fatal("revision depends on record order")
	}
	if a == EditRevision("channel", map[string]string{"url": "record1", "token": "record3"}) {
		t.Fatal("replacement did not change revision")
	}
}
