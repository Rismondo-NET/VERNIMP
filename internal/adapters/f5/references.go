package f5

import (
	"context"
	"net/url"
	"slices"
	"strings"

	"github.com/Rismondo-NET/VERNIMP/internal/cause"
	"github.com/Rismondo-NET/VERNIMP/internal/remote"
)

type collection[T any] struct {
	Items []T    `json:"items"`
	Total int    `json:"totalItems"`
	Next  string `json:"nextLink"`
}

func (c collection[T]) complete() bool {
	return c.Total >= 0 && c.Total <= len(c.Items) && c.Next == ""
}

func (c *client) profiles(ctx context.Context) ([]profile, error) {
	var res collection[profile]
	found, err := c.get(ctx, profileRoot, url.Values{"$top": {"1000"}}, &res)
	if err != nil {
		return nil, err
	}
	if !found || !res.complete() {
		return nil, remote.Errorf(remote.Retryable, "BIG-IP did not report a complete client SSL profile inventory")
	}
	return res.Items, nil
}

func (c *client) checkChildren(ctx context.Context, parent string) error {
	profiles, err := c.profiles(ctx)
	if err != nil {
		return err
	}
	return refuseInheritedChildren(profiles, parent)
}

func refuseInheritedChildren(profiles []profile, parent string) error {
	var children []string
	for _, child := range profiles {
		defaults := child.DefaultsFrom
		if defaults == "" {
			continue
		}
		if !strings.HasPrefix(defaults, "/") {
			partition, _, _ := splitRef(child.FullPath)
			if strings.Contains(defaults, "/") {
				defaults = "/" + defaults
			} else {
				defaults = ref(partition, defaults)
			}
		}
		if defaults != parent {
			continue
		}
		switch string(child.Inherits) {
		case "false", "\"false\"", "\"disabled\"":
			continue
		}
		if !validObservedPath(child.FullPath) {
			return remote.Errorf(remote.Conflict, "BIG-IP reported an unreadable child of client SSL profile %s", parent)
		}
		children = append(children, child.FullPath)
	}
	if len(children) > 0 {
		slices.Sort(children)
		names := strings.Join(slices.Compact(children), ", ")
		return cause.With(remote.Errorf(remote.Conflict, "Client SSL profiles inherit certKeyChain from %s: %s", parent, names),
			cause.F5InheritedClientSSL, map[string]any{"profile": parent, "children": names})
	}
	return nil
}

// References can be nested even though a writable profile must be top-level.
func validObservedPath(value string) bool {
	path, ok := strings.CutPrefix(value, "/")
	if !ok || !strings.Contains(path, "/") {
		return false
	}
	for _, segment := range strings.Split(path, "/") {
		if !component.MatchString(segment) {
			return false
		}
	}
	return true
}

type virtualServer struct {
	FullPath string `json:"fullPath"`
	Profiles struct {
		Items []struct {
			FullPath string `json:"fullPath"`
		} `json:"items"`
		Next string `json:"nextLink"`
		Link string `json:"link"`
	} `json:"profilesReference"`
}

func (c *client) virtuals(ctx context.Context) ([]virtualServer, error) {
	var res collection[virtualServer]
	found, err := c.get(ctx, "/mgmt/tm/ltm/virtual", url.Values{"$top": {"1000"}, "expandSubcollections": {"true"}}, &res)
	if err != nil {
		return nil, err
	}
	if !found || !res.complete() {
		return nil, remote.Errorf(remote.Retryable, "BIG-IP did not report a complete virtual server inventory")
	}
	for _, virtual := range res.Items {
		if !validObservedPath(virtual.FullPath) {
			return nil, remote.Errorf(remote.Retryable, "BIG-IP reported a virtual server without a usable path")
		}
		if virtual.Profiles.Next != "" || virtual.Profiles.Items == nil && virtual.Profiles.Link != "" {
			return nil, remote.Errorf(remote.Retryable, "BIG-IP reported an incomplete profile list for virtual server %s", virtual.FullPath)
		}
		for _, profile := range virtual.Profiles.Items {
			if !validObservedPath(profile.FullPath) {
				return nil, remote.Errorf(remote.Retryable, "BIG-IP reported a virtual server profile reference without a usable path")
			}
		}
	}
	slices.SortFunc(res.Items, func(a, b virtualServer) int { return strings.Compare(a.FullPath, b.FullPath) })
	return res.Items, nil
}
