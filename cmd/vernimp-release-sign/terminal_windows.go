package main

import (
	"os"

	"golang.org/x/sys/windows"
)

func hideEcho(terminal *os.File) (func(), error) {
	fd := windows.Handle(terminal.Fd())
	var original uint32
	if err := windows.GetConsoleMode(fd, &original); err != nil {
		return nil, err
	}
	mode := (original | windows.ENABLE_LINE_INPUT) &^ (windows.ENABLE_ECHO_INPUT | windows.ENABLE_PROCESSED_INPUT)
	if err := windows.SetConsoleMode(fd, mode); err != nil {
		return nil, err
	}
	return func() { _ = windows.SetConsoleMode(fd, original) }, nil
}
