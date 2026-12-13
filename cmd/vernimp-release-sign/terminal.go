package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
)

func readPassphrase(prompt string) ([]byte, error) {
	restore, err := hideEcho(os.Stdin)
	if err != nil {
		return nil, errors.New("a terminal with echo control is required for the passphrase")
	}
	defer func() {
		restore()
		fmt.Fprintln(os.Stderr)
	}()
	fmt.Fprint(os.Stderr, prompt)
	reader := bufio.NewReaderSize(os.Stdin, 4096)
	line, err := reader.ReadSlice('\n')
	defer clear(line)
	if err != nil {
		return nil, errors.New("could not read a bounded passphrase from the terminal")
	}
	password := bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
	if len(password) == 0 {
		return nil, errors.New("an empty passphrase is refused")
	}
	return bytes.Clone(password), nil
}
