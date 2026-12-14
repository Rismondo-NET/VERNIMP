package workerdouble

// Stored reports whether the host holds fp in its certificate store as its own
// import with the private key, as the Windows agent's managed-leaf check does.
func (d *Double) Stored(fp string) bool {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.owned[fp] && d.installed[fp].PrivateKey != nil
}

// StoredCount is the number of certificates the host holds with a private key.
func (d *Double) StoredCount() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	n := 0
	for _, c := range d.installed {
		if c.PrivateKey != nil {
			n++
		}
	}
	return n
}

// Forget models someone at the host deleting fp from the store: the agent no
// longer reports it and a later import is a new write.
func (d *Double) Forget(fp string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.installed, fp)
	delete(d.owned, fp)
}
