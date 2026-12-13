package main

import (
	"os"

	"golang.org/x/sys/unix"
)

func hideEcho(terminal *os.File) (func(), error) {
	fd := int(terminal.Fd())
	original, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, err
	}
	mode := *original
	mode.Lflag = (mode.Lflag | unix.ICANON) &^ (unix.ECHO | unix.ECHONL | unix.ISIG)
	if err := unix.IoctlSetTermios(fd, unix.TCSETSF, &mode); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, unix.TCSETSF, original) }, nil
}
