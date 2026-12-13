package authn

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"

	protocol "github.com/go-ldap/ldap/v3"

	"github.com/Rismondo-NET/VERNIMP/internal/authn/entraid"
	"github.com/Rismondo-NET/VERNIMP/internal/store"
)

// NormalizeTeamPrincipal validates an administrator's member-source identifier.
func NormalizeTeamPrincipal(source, value string) (string, error) {
	value = strings.TrimSpace(value)
	switch source {
	case SourceDirectory:
		if !entraid.ValidID(value) {
			return "", errors.New("enter an Entra group object ID")
		}
		return strings.ToLower(value), nil
	case SourceLDAP:
		dn, err := protocol.ParseDN(value)
		if err != nil || len(dn.RDNs) == 0 {
			return "", errors.New("enter an LDAP group distinguished name")
		}
		return dn.String(), nil
	case SourceLocal:
		if value == "" {
			return "", errors.New("select a local user")
		}
		return value, nil
	default:
		return "", errors.New("select a member source")
	}
}

// recordTeamSignIn records verified groups and resolves grants at sign-in.
func (s *Service) recordTeamSignIn(ctx context.Context, tx *sql.Tx, u *store.User, groups []string) error {
	if u.External() {
		source := UserSource(*u)
		verified := make([]string, 0, len(groups))
		for _, group := range groups {
			switch source {
			case SourceDirectory:
				if entraid.ValidID(group) {
					verified = append(verified, strings.ToLower(group))
				}
			case SourceLDAP:
				if dn, err := protocol.ParseDN(group); err == nil && len(dn.RDNs) > 0 {
					verified = append(verified, dn.String())
				}
			}
		}
		if err := store.ReplaceVerifiedTeamGroups(ctx, tx, u.ID, source, verified); err != nil {
			return err
		}
	}
	var err error
	u.TeamGrants, err = store.TeamGrants(ctx, tx, *u)
	return err
}

func entraTeamGroups(ctx context.Context, q store.Querier, who entraid.Identity) ([]string, error) {
	allowed, err := store.DirectoryTeamGroups(ctx, q, SourceDirectory)
	if err != nil || len(allowed) == 0 || who.GroupsOverage {
		return nil, err
	}
	groups := make([]string, 0)
	for _, id := range who.Groups {
		id = strings.ToLower(id)
		if slices.Contains(allowed, id) {
			groups = append(groups, id)
		}
	}
	return groups, nil
}
