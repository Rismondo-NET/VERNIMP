// Package githubdouble models GitHub's release and commit REST responses.
package githubdouble

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// Response shapes and media-type negotiation are from the REST reference:
// https://docs.github.com/en/rest/releases/releases#list-releases
// https://docs.github.com/en/rest/releases/releases#get-a-release
// https://docs.github.com/en/rest/releases/assets#get-a-release-asset
// https://docs.github.com/en/rest/commits/commits#get-a-commit
// https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api

type Asset struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	State  string `json:"state"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
}
type Release struct {
	ID         int64   `json:"id"`
	Tag        string  `json:"tag_name"`
	Draft      bool    `json:"draft"`
	Prerelease bool    `json:"prerelease"`
	Assets     []Asset `json:"assets"`
}
type Double struct {
	Repo, Bearer string
	Releases     []Release
	Commits      map[string]string
	Assets       map[int64]http.HandlerFunc
	RateLimited  bool
}

func (d Double) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if d.Bearer != "" && r.Header.Get("Authorization") != "Bearer "+d.Bearer {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	suffix, ok := strings.CutPrefix(r.URL.Path, "/repos/"+d.Repo+"/")
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if d.RateLimited {
		w.Header().Set("X-RateLimit-Remaining", "0")
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case suffix == "releases":
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		per, _ := strconv.Atoi(r.URL.Query().Get("per_page"))
		if per < 1 || per > 100 {
			per = 30
		}
		start := min((page-1)*per, len(d.Releases))
		end := min(start+per, len(d.Releases))
		_ = json.NewEncoder(w).Encode(append([]Release{}, d.Releases[start:end]...))
		return
	case strings.HasPrefix(suffix, "releases/assets/"):
		n, _ := strconv.ParseInt(strings.TrimPrefix(suffix, "releases/assets/"), 10, 64)
		if h := d.Assets[n]; h != nil && r.Header.Get("Accept") == "application/octet-stream" {
			w.Header().Del("Content-Type")
			h(w, r)
			return
		}
	case strings.HasPrefix(suffix, "releases/"):
		n, _ := strconv.ParseInt(strings.TrimPrefix(suffix, "releases/"), 10, 64)
		for _, release := range d.Releases {
			if release.ID == n {
				_ = json.NewEncoder(w).Encode(release)
				return
			}
		}
	case strings.HasPrefix(suffix, "commits/refs/tags/"):
		if sha := d.Commits[strings.TrimPrefix(suffix, "commits/refs/tags/")]; sha != "" {
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": sha, "commit": map[string]string{"message": "release"}})
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}
