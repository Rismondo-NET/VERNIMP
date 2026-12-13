package web

import _ "embed"

//go:embed brand/brand.json
var trayIdentity string

// TrayIdentity gives the Windows agent the same small mark as the favicon.
func TrayIdentity() string { return trayIdentity }
