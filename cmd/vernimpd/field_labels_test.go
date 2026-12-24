package main

import (
	"io"
	"log/slog"
	"regexp"
	"strings"
	"testing"
)

// The console draws its forms from these fields. The label names what belongs
// in the field, what to enter is the hint and an example is the placeholder.
func TestFieldLabelsAreNouns(t *testing.T) {
	notNoun := regexp.MustCompile(`(?i)^(the|a|an|optional|enter|leave|if|host:port)\b|[.;,:]( |$)|://|\be\.g\b`)
	check := func(owner, name, label, hint string) {
		if label == "" || len(label) > 45 || notNoun.MatchString(label) {
			t.Errorf("%s, %s: the label %q is not a short noun", owner, name, label)
		}
		if hint != "" && !strings.HasSuffix(hint, ".") {
			t.Errorf("%s, %s: the hint %q is not a sentence", owner, name, hint)
		}
	}
	shipped := options(slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, d := range shipped.DNS.Definitions() {
		for _, f := range d.Fields {
			check(d.ID, f.Name, f.Description, f.Hint)
		}
	}
	manifests := shipped.Adapters.Manifests()
	for _, build := range shipped.PersistentAdapters {
		manifests = append(manifests, build(nil).Manifest())
	}
	for _, m := range manifests {
		for _, f := range m.ConfigSchema {
			check(m.Type, f.Name, f.Description, f.Hint)
		}
	}
}
