package builtin

import "github.com/Rismondo-NET/VERNIMP/internal/adapters/proxmox"

func init() {
	register(proxmox.NewVE)
	register(proxmox.NewBackup)
	register(proxmox.NewMail)
}
