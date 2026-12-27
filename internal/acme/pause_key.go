package acme

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"net/url"
	"path"
	"strings"
)

// DirectoryPauseKeys are the keys under which the engine holds back an ACME
// directory after a rate limit (engine.PauseHost). The first is the one that a
// rate limit stores (DirectoryPauseKey). The second is the host as written,
// the key of pauses stored before; they are read until they end.
func DirectoryPauseKeys(directoryURL string) []string {
	key := DirectoryPauseKey(directoryURL)
	if u, err := url.Parse(directoryURL); err == nil && u.Host != "" {
		return []string{key, u.Host}
	}
	return []string{key}
}

// DirectoryPauseKey is the host of the directory and a short digest of its URL
// in one spelling: scheme and host in lower case, no dot at the end of the host,
// no default port, no slash at the end of the path. Two directories on one host
// are paused apart, and the path or query, which can hold a token, is neither
// stored nor shown: remote.PausedName leaves only the host. Text that is no URL
// gets a key too, so that a directory is never without one.
func DirectoryPauseKey(directoryURL string) string {
	host, one := directorySpelling(directoryURL)
	sum := sha256.Sum256([]byte(one))
	return host + "#" + hex.EncodeToString(sum[:8])
}

func directorySpelling(directoryURL string) (host, one string) {
	u, err := url.Parse(strings.TrimSpace(directoryURL))
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", directoryURL
	}
	scheme := strings.ToLower(u.Scheme)
	host, port := strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), u.Port()
	if port == "443" && scheme == "https" {
		port = ""
	}
	if port != "" || strings.Contains(host, ":") {
		host = strings.TrimSuffix(net.JoinHostPort(host, port), ":")
	}
	one = scheme + "://" + host + strings.TrimSuffix(path.Clean("/"+u.Path), "/")
	if u.RawQuery != "" {
		one += "?" + u.RawQuery
	}
	return host, one
}
