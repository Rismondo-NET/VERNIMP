package main

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/Rismondo-NET/VERNIMP/internal/installer"
)

func TestFailureNamesOnlyItsOwnCause(t *testing.T) {
	got := failure(fmt.Errorf("open /somewhere: %w", installer.ErrNamesUnfinished))
	if !strings.Contains(got, "reconfigure --adopt") || strings.Contains(got, "somewhere") {
		t.Fatal(got)
	}
	got = failure(errors.New("https://example.invalid/?token=hunter2"))
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "did not complete") || !strings.Contains(got, "recover status") {
		t.Fatal(got)
	}
}
