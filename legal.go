// Package vernimp carries the license texts of the product, so that every
// binary that is handed on contains them.
package vernimp

import (
	_ "embed"
	"io"
	"net/url"
	"regexp"
)

// SourceURL is where the console offers its source code. The license asks
// whoever runs a modified version for others over a network to offer the source
// of that version (AGPL-3.0, section 13), so a fork puts its own address here.
const SourceURL = "https://github.com/Rismondo-NET/VERNIMP"

// SPDX is the identifier of the license of VERNIMP itself.
const SPDX = "AGPL-3.0-only"

var (
	//go:embed LICENSE
	License string
	//go:embed NOTICE
	Notice string
	//go:embed THIRD-PARTY-NOTICES
	ThirdPartyNotices string
)

// sourceAddress is the exact source of this one build, for a changed version
// whose version number does not lead to it. Set it when building:
//
//	-ldflags "-X github.com/Rismondo-NET/VERNIMP.sourceAddress=https://example.org/source.tar.gz"
var sourceAddress string

var (
	releaseVersion = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)
	commitVersion  = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+-dev\.([0-9a-f]{40})$`)
)

// SourceOf is the address of the source of one build: the tag of a release, the
// commit of a development build. The short form in development agents is not
// used: with uncommitted changes it is a digest that looks the same. exact is false when the version does not
// identify the source, as with uncommitted changes; the address is then the
// repository.
func SourceOf(version string) (address string, exact bool) {
	return sourceOf(version, sourceAddress)
}

func sourceOf(version, override string) (address string, exact bool) {
	if u, err := url.Parse(override); err == nil && u.Scheme == "https" && u.Host != "" {
		return override, true
	}
	if releaseVersion.MatchString(version) {
		return SourceURL + "/tree/v" + version, true
	}
	if m := commitVersion.FindStringSubmatch(version); m != nil {
		return SourceURL + "/tree/" + m[1], true
	}
	return SourceURL, false
}

// WriteLicenses prints where the source of one version is, then the notice, the
// license and the third-party notices. Copies that are handed on carry it.
func WriteLicenses(w io.Writer, version string) error {
	address, exact := SourceOf(version)
	source := "Source code of version " + version + ", free of charge:\n" + address + "\n"
	if !exact {
		source = "Version " + version + " is a development build that does not name its exact source.\n" +
			"Ask whoever gave you this copy for it. The project is at\n" + address + "\n"
	}
	for i, text := range []string{source, Notice, License, ThirdPartyNotices} {
		if i > 0 {
			if _, err := io.WriteString(w, "\n\n"); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, text); err != nil {
			return err
		}
	}
	return nil
}
