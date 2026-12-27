// Package setup provides the installed agent with the same consent wizard
// that NSIS ships. Keep it separate from the service's flat code directory.
package setup

import "embed"

//go:embed Wizard.ps1 Wizard.xaml Steps.ps1 installer.ico
var Page embed.FS
