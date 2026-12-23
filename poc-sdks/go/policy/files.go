// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
)

// parseFile reads b as a file holding an object of kind what, which build makes from the value read.
func parseFile[T any](b []byte, what string, build func(json.Value) (T, error)) (T, error) {
	t, err := readFile(b, build)
	if err != nil {
		var zero T
		return zero, malformedFile(what+" file", err)
	}
	return t, nil
}

// parseWire reads b as the wire bytes of an object of kind what, which build makes from the value read.
func parseWire[T any](b []byte, what string, build func(json.Value) (T, error)) (T, error) {
	v, err := json.ReadWire(b)
	if err == nil {
		var t T
		if t, err = build(v); err == nil {
			return t, nil
		}
	}
	var zero T
	return zero, malformed(what, err)
}

// wire returns v's canonical bytes, the wire form of an object of kind what.
func wire(what string, v json.Value) ([]byte, error) {
	b, err := json.Wire(v)
	if err != nil {
		return nil, fmt.Errorf("paztport policy: the %s can't be written: %w", what, err)
	}
	return b, nil
}

// loadFile reads the file at path as parseFile reads bytes, and names the file in a refusal. A file that
// can't be read is refused with the *fs.PathError that says why, which holds the path: a path is
// configuration, not input, so it is named.
func loadFile[T any](path, what string, build func(json.Value) (T, error)) (T, error) {
	var zero T
	f, err := os.Open(path)
	if err != nil {
		return zero, unreadable(what, err)
	}
	defer f.Close()
	// One byte past the limit is all the reader needs to refuse the file at the size step, so a file of any
	// size is read no further.
	b, err := io.ReadAll(io.LimitReader(f, json.FileBytes+1))
	if err != nil {
		return zero, unreadable(what, err)
	}
	t, err := readFile(b, build)
	if err != nil {
		return zero, malformedFile(what+" file "+path, err)
	}
	return t, nil
}

// unreadable returns the refusal of a file of kind what that can't be read, for the reason err gives.
func unreadable(what string, err error) error {
	return fmt.Errorf("paztport policy: can't read the %s file: %w", what, err)
}

func readFile[T any](b []byte, build func(json.Value) (T, error)) (T, error) {
	v, err := json.ReadFile(b)
	if err != nil {
		var zero T
		return zero, err
	}
	return build(v)
}

// olderFormat is what a file's refusal adds when a value in it is not a key text: the cause an operator most
// often meets, a file left from an earlier wire version, whose keys name no suite. The keys package says the
// same of a key file.
const olderFormat = "a key that names no signature suite was written for an earlier wire version, so make new keys"

// malformedFile returns the refusal of a file, named in what, for the reason err gives, and says to make new
// keys when the reason is a value that is not a key text. Wire bytes get no such word: they are another
// party's, and no file of an earlier version.
func malformedFile(what string, err error) error {
	var key *notKeyText
	if errors.As(err, &key) {
		return fmt.Errorf("paztport policy: malformed %s: %w: %s", what, err, olderFormat)
	}
	return malformed(what, err)
}

// malformed returns the refusal of an object of kind what, for the reason err gives.
func malformed(what string, err error) error {
	return fmt.Errorf("paztport policy: malformed %s: %w", what, err)
}
