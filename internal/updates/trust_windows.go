package updates

// Windows supports offline verification with an explicitly provided pin file.
// Managed installations and the on-host pin store are Linux-only.
func LoadTrust() (Trust, error) { return TrustFromRecords(nil, nil) }
