package store

// GroupRole assigns one console role to a directory group. Group is the
// provider's stable identifier and DisplayName is the administrator's label.
type GroupRole struct {
	Group       string `json:"group"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role"`
	// Target is the tenant the role is for, or PlatformTarget. Only the LDAP
	// directory of an installation with tenants uses it.
	Target string `json:"target,omitempty"`
}

// EntraRoles controls the accepted sources of an Entra user's console role.
type EntraRoles struct {
	AppRoles     bool        `json:"appRoles"`
	GroupMapping bool        `json:"groupMapping"`
	Groups       []GroupRole `json:"groups"`
}
