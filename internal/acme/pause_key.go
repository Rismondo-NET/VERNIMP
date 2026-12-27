package acme

import (
	"net"
	"net/url"
	"path"
	"strings"
)

// DirectoryPauseKeys are the keys under which the engine holds back an ACME
// directory after a rate limit (engine.PauseHost). The first is the one that a
// rate limit stores: the directory URL in one spelling, with scheme and host in
// lower case, no dot at the end of the host, no default port and no slash at
// the end of the path. Two directories on one host are paused apart. Text that
// is no URL is its own key, so that a directory is never without one. The
// second is the host as written, the key of pauses stored before; they are read
// until they end.
func DirectoryPauseKeys(directoryURL string) []string {
	key := DirectoryPauseKey(directoryURL)
	if u, err := url.Parse(directoryURL); err == nil && u.Host != "" && u.Host != key {
		return []string{key, u.Host}
	}
	return []string{key}
}

// DirectoryPauseKey is the first of DirectoryPauseKeys.
func DirectoryPauseKey(directoryURL string) string {
	u, err := url.Parse(strings.TrimSpace(directoryURL))
	if err != nil || u.Host == "" || u.Opaque != "" {
		return directoryURL
	}
	scheme := strings.ToLower(u.Scheme)
	host, port := strings.TrimSuffix(strings.ToLower(u.Hostname()), "."), u.Port()
	if port == "443" && scheme == "https" {
		port = ""
	}
	if port != "" || strings.Contains(host, ":") {
		host = net.JoinHostPort(host, port)
		host = strings.TrimSuffix(host, ":")
	}
	p := strings.TrimSuffix(path.Clean("/"+u.Path), "/")
	key := scheme + "://" + host + p
	if u.RawQuery != "" {
		key += "?" + u.RawQuery
	}
	return key
}
