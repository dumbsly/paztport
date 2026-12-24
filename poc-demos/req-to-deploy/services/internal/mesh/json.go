// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// ReadJSON reads body as one JSON object into v, refusing a member v does not name and anything after the
// object: a service acts on every value it is sent or refuses the request, and ignores none.
func ReadJSON(body []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return errors.New("the body is not the JSON object expected")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("the body holds more than one JSON value")
	}
	return nil
}

// JSON returns the answer status with v as its JSON body.
func JSON(status int, v any) Answer {
	body, err := json.Marshal(v)
	if err != nil {
		return Answer{Status: 500}
	}
	return Answer{Status: status, Body: body}
}

// Failed returns the answer status with the body {"error":"<why>"}.
func Failed(status int, why string) Answer {
	return JSON(status, map[string]string{"error": why})
}

// ReadSecret reads a secret a service is given as a file, without the white space around it. It refuses an
// empty one, which would authenticate anyone, and names the file, never what it holds.
func ReadSecret(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("mesh: can't read the secret file: %w", err)
	}
	if b = bytes.TrimSpace(b); len(b) == 0 {
		return nil, fmt.Errorf("mesh: the secret file %s is empty", path)
	}
	return b, nil
}

// IsCommit reports whether s is a full Git object id: 40 or 64 lower-case hex digits.
func IsCommit(s string) bool {
	return (len(s) == 40 || len(s) == 64) && isHex(s)
}

// IsDigest reports whether s is an image digest: "sha256:" and 64 lower-case hex digits.
func IsDigest(s string) bool {
	hex, ok := strings.CutPrefix(s, "sha256:")
	return ok && len(hex) == 64 && isHex(hex)
}

// isHex reports whether s holds only the digits 0 to 9 and a to f.
func isHex(s string) bool {
	for i := range len(s) {
		if c := s[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
