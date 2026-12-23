// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package vectorkey hands the module's tests the vector files' keys as the SDK's own key types. It sits apart
// from package vectors, which imports only the standard library so that package keys' own tests may import it;
// this one reads each key text with package keys. Only tests import it.
package vectorkey

import (
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
)

// Vector returns the vector key called name ([vectors.VectorKey]), read from its key texts. It fails the test if
// the SDK refuses a text, or gives the private key another public key than the file lists.
func Vector(t testing.TB, name string) (keys.Private, keys.Public) {
	t.Helper()
	return read(t, name, vectors.VectorKey)
}

// Rules returns the key called name as http-v5.json's rules section finds it ([vectors.RulesKey]), read from its
// key texts as Vector reads one.
func Rules(t testing.TB, name string) (keys.Private, keys.Public) {
	t.Helper()
	return read(t, name, vectors.RulesKey)
}

func read(t testing.TB, name string, texts func(testing.TB, string) (priv, pub string)) (keys.Private, keys.Public) {
	t.Helper()
	privText, pubText := texts(t, name)
	priv, err := keys.ParsePrivate(privText)
	if err != nil {
		t.Fatalf("vectorkey: the private key %q does not read: %v", name, err)
	}
	pub, err := keys.ParsePublic(pubText)
	if err != nil {
		t.Fatalf("vectorkey: the public key %q does not read: %v", name, err)
	}
	if priv.Public() != pub {
		t.Fatalf("vectorkey: the private key %q has another public key than the file lists", name)
	}
	return priv, pub
}

// RawSig returns, as the base64url a sig member holds, the bare Ed25519 signature of the vector key called name
// over msg exactly as given ([vectors.RawSign]): the signature no SDK signer makes, over bytes with no suite
// line, with another suite's line, or of a body the signer refuses.
func RawSig(t testing.TB, name string, msg []byte) string {
	t.Helper()
	return b64.Encode(vectors.RawSign(t, name, msg))
}

// Bare returns the base64url of key text s, the part after its suite name. A test that looks for a leaked key
// searches for it, since a message that dropped only the suite name would still hold it.
func Bare(t testing.TB, s string) string {
	t.Helper()
	_, encoded, ok := strings.Cut(s, ".")
	if !ok || encoded == "" {
		t.Fatalf("vectorkey: the text has no suite name to cut")
	}
	return encoded
}

// Relabel returns key text s under the suite name suite, its bytes unchanged: a key no SDK can use that holds a
// real key's bytes.
func Relabel(t testing.TB, s, suite string) string {
	t.Helper()
	return suite + "." + Bare(t, s)
}

// Quotes reports whether msg holds the key text s, or the base64url after its suite name.
func Quotes(t testing.TB, msg, s string) bool {
	t.Helper()
	return strings.Contains(msg, s) || strings.Contains(msg, Bare(t, s))
}
