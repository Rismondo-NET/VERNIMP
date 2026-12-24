package app

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// becomeService gives up root for good. The service user controls the files of
// the service, so a command that only needs those files works with the rights of
// that user: it can neither be led to a file of root nor leave one behind.
func becomeService(cfg Config) error {
	if os.Geteuid() != 0 || cfg.ServiceUser == "" {
		return nil
	}
	uid, gid, err := lookupUser(cfg.ServiceUser)
	if err != nil {
		return fmt.Errorf("service_user %q: %w", cfg.ServiceUser, err)
	}
	if err := errors.Join(syscall.Setgroups([]int{gid}), syscall.Setgid(gid), syscall.Setuid(uid)); err != nil {
		return fmt.Errorf("continue as %s: %w", cfg.ServiceUser, err)
	}
	return nil
}
