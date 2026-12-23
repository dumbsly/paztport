// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package keys

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/text"
)

// maxSuiteName is the most characters a suite name holds.
const maxSuiteName = 32

// notKeyText says what a key text is, for a refusal of one that is not. It never holds the text refused.
const notKeyText = "not a key text (<suite>.<base64url>)"

var (
	errKeyText     = errors.New("paztport keys: " + notKeyText)
	errSuite       = errors.New("paztport keys: the private key is in a signature suite this SDK does not implement")
	errNotPrivate  = errors.New("paztport keys: the key text is in the suite ed25519 and its bytes are not a private key of it")
	errNoSigning   = errors.New("paztport keys: there is no signing key")
	errOlderFormat = "a key that names no signature suite was written for an earlier wire version, so make new keys"
)

// Public is a public key as its key text gives it: the suite the text names, and the key when this package can
// use it. The zero Public is no key and verifies nothing. A Public never changes, and two are equal, by ==,
// exactly when their key texts are.
//
// A public key's text is not a secret, and a Public stays a plain comparable value, so its text is kept out of
// output only where fmt calls its methods: printed itself, or in an exported field, a slice or a map, String and
// Format write its suite alone. A struct that holds a Public in an unexported field, as a verifier holds its
// keyrings, prints the key's text when the struct is printed, since fmt reads such a field by reflection.
type Public struct {
	text   string
	suite  string
	point  [ed25519PublicSize]byte // the Ed25519 key A, when usable
	usable bool
}

// Private is a private key this process signs with, and its public key. The zero Private is no key: [Sign]
// refuses it, and [Private.IsZero] reports it. A Private never changes. It does not compare with ==: ask IsZero,
// or compare two keys' [Private.Public].
//
// The key's text and seed are the secret, and they are held where neither fmt nor log/slog looks: behind a
// function, which both print as an address under every verb. So no print of a Private writes them, whether it is
// printed itself, by value or by pointer, or sits in a struct, a slice, a map or an array, in an exported field
// or an unexported one, where fmt reads a value by reflection and calls none of its methods. encoding/json and
// encoding/gob find no exported field and write nothing of it. String and Format give the readable form, the
// suite alone. The one way the text leaves a Private is [Private.Text]. Its public key is no secret, and a print
// that reads a Private by reflection writes that key's text, as it does a [Public]'s.
type Private struct {
	held func() *secret // nil for the zero Private
	pub  Public
}

// secret is what a Private holds behind its function.
type secret struct {
	text string
	key  [ed25519PrivateSize]byte // the Ed25519 seed, then the public key, as crypto/ed25519 holds a private key
}

// IsKeyText reports whether s is a key text by its grammar alone (spec wire.md, Suites): a suite name, which
// matches [a-z0-9]+(-[a-z0-9]+)* and is at most 32 characters, then '.', then the canonical base64url of at least
// one byte. It says nothing of the suite or the bytes, so every reader, whatever suites it builds, agrees on
// which texts are key texts. A key with no suite, as earlier wire versions wrote it, is not one.
func IsKeyText(s string) bool {
	_, _, ok := split(s)
	return ok
}

// split returns the suite name and the decoded bytes of key text s, and whether s is a key text.
func split(s string) (suite string, der []byte, ok bool) {
	suite, encoded, found := strings.Cut(s, ".")
	if !found || !isSuiteName(suite) {
		return "", nil, false
	}
	der, err := b64.Decode(encoded)
	if err != nil || len(der) == 0 {
		return "", nil, false
	}
	return suite, der, true
}

// isSuiteName reports whether s is a suite name: runs of a to z and 0 to 9, joined by single hyphens, at most
// 32 characters in all.
func isSuiteName(s string) bool {
	if s == "" || len(s) > maxSuiteName {
		return false
	}
	hyphen := true // whether the character before was a hyphen, or there was none
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z' || '0' <= c && c <= '9':
			hyphen = false
		case c == '-' && !hyphen:
			hyphen = true
		default:
			return false
		}
	}
	return !hyphen
}

// Implements reports whether this package builds the suite called suite: only [Ed25519]. A caller that must tell
// a key it cannot use for its suite from one whose bytes are not a key of a suite it builds asks this.
func Implements(suite string) bool {
	return suite == Ed25519
}

// ParsePublic reads a public key from its key text. The error is for a text that is not a key text, and never
// quotes it. A key text in a suite this package does not build, or in [Ed25519] with bytes that are not the
// 44-byte SubjectPublicKeyInfo, reads: it is a key that is not [Public.Usable], under which nothing verifies.
func ParsePublic(keyText string) (Public, error) {
	suite, der, ok := split(keyText)
	if !ok {
		return Public{}, errKeyText
	}
	p := Public{text: keyText, suite: suite}
	if Implements(suite) {
		p.point, p.usable = ed25519Public(der)
	}
	return p, nil
}

// Text returns the key text the key was read from: "" for the zero Public.
func (p Public) Text() string {
	return p.text
}

// Suite returns the name of the key's suite: "" for the zero Public.
func (p Public) Suite() string {
	return p.suite
}

// Usable reports whether this package builds the key's suite and the key's bytes pass that suite's key rule: for
// [Ed25519], rule 1, the 44-byte SubjectPublicKeyInfo. It does not say that any signature verifies under the
// key: a point of small order is usable, and rule 4 refuses every signature under it.
func (p Public) Usable() bool {
	return p.usable
}

// String returns the key's suite, in a form for a log. It leaves the key text out, so that printing a value
// that holds keys does not write them; Text gives the text.
func (p Public) String() string {
	return "keys.Public(" + p.suite + ")"
}

// Format writes String for every verb fmt hands it, %#v and %d among them. It is not called for a Public read
// through an unexported field, or for %p of the value, which print the fields: see [Public].
func (p Public) Format(f fmt.State, _ rune) {
	io.WriteString(f, p.String())
}

// ParsePrivate reads a private key this process is to sign with from its key text. It refuses a text that is
// not a key text, one in a suite this package does not build, and one in [Ed25519] whose bytes are not the
// 48-byte PKCS#8 of a private key, a public key's text among them. No error quotes the text.
func ParsePrivate(keyText string) (Private, error) {
	suite, der, ok := split(keyText)
	if !ok {
		return Private{}, errKeyText
	}
	if !Implements(suite) {
		return Private{}, errSuite
	}
	key, pub, ok := ed25519Private(der)
	if !ok {
		return Private{}, errNotPrivate
	}
	public, err := ParsePublic(Ed25519 + "." + b64.Encode(pub))
	if err != nil || !public.usable {
		// The public key is written by this package from 32 bytes, so it always reads.
		return Private{}, errNotPrivate
	}
	held := &secret{text: keyText, key: key}
	return Private{held: func() *secret { return held }, pub: public}, nil
}

// Generate returns a new private key in the suite [Ed25519], from the system's random source.
func Generate() (Private, error) {
	der, err := ed25519Generate()
	if err != nil {
		return Private{}, fmt.Errorf("paztport keys: can't make a key: %w", err)
	}
	return ParsePrivate(Ed25519 + "." + b64.Encode(der))
}

// IsZero reports whether k is the zero Private, which is no key.
func (k Private) IsZero() bool {
	return k.held == nil
}

// Text returns the private key's key text, the secret a key file holds: "" for the zero Private.
func (k Private) Text() string {
	if k.held == nil {
		return ""
	}
	return k.held().text
}

// Suite returns the name of the key's suite: "" for the zero Private.
func (k Private) Suite() string {
	return k.pub.suite
}

// Public returns the key's public key: the zero Public for the zero Private.
func (k Private) Public() Public {
	return k.pub
}

// String returns the key's suite and nothing of the key, so that printing a value that holds a private key
// does not write the secret.
func (k Private) String() string {
	return "keys.Private(" + k.pub.suite + ")"
}

// Format writes String, the readable form, for every verb fmt hands it. Where fmt does not call it, a Private in
// an unexported field or %p of the value, the secret is still not printed: it is behind a function. See [Private].
func (k Private) Format(f fmt.State, _ rune) {
	io.WriteString(f, k.String())
}

// LoadPrivate reads a private key file, such as <svc>.key or policy.key: the key text ParsePrivate reads, with
// the space, tab, line feed and carriage return around it trimmed. A refusal names the file, says which fault
// it is, and never quotes the file. A file whose value is not a key text is refused with the reason an operator
// most often meets: it was written for an earlier wire version.
func LoadPrivate(path string) (Private, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Private{}, fmt.Errorf("paztport keys: can't read the key file: %w", err)
	}
	key, err := ParsePrivate(text.TrimFileSpace(string(b)))
	switch {
	case errors.Is(err, errKeyText):
		return Private{}, errors.New("paztport keys: " + path + ": " + notKeyText + ": " + errOlderFormat)
	case errors.Is(err, errSuite):
		return Private{}, errors.New("paztport keys: " + path +
			": the private key is in a signature suite this SDK does not implement")
	case err != nil:
		return Private{}, errors.New("paztport keys: " + path +
			": the key text is in the suite ed25519 and its bytes are not a private key of it")
	}
	return key, nil
}

// LoadPin reads a pinned policy key, such as policy.pub: the file's text with the space, tab, line feed and
// carriage return around it trimmed. It refuses a file whose value is not a key text, naming the file and never
// quoting it: one written for an earlier wire version, whose key names no suite, is such a file. It checks the
// grammar and nothing more: a pin in a suite this package does not build, or whose bytes are not a key, reads,
// and nothing verifies under it. A keyring or certificate that names another text never verifies under the pin.
func LoadPin(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("paztport keys: can't read the pin file: %w", err)
	}
	pin := text.TrimFileSpace(string(b))
	if !IsKeyText(pin) {
		return "", errors.New("paztport keys: " + path + ": " + notKeyText + ": " + errOlderFormat)
	}
	return pin, nil
}

// SignedBytes returns the bytes a signature is over (spec wire.md, Suites):
//
//	utf8(domain) || utf8(suite) || 0x0A || body
//
// with domain the message kind's domain prefix, which ends in a line feed, and suite the name of the suite of
// the key that signs or verifies. It is the one place a prefix, a suite name and a body meet: [Sign] and
// [Verify] call it, and so does each message's own SigningBytes, for the vectors that pin the bytes.
func SignedBytes(domain, suite string, body []byte) []byte {
	out := make([]byte, 0, len(domain)+len(suite)+1+len(body))
	out = append(out, domain...)
	out = append(out, suite...)
	out = append(out, '\n')
	return append(out, body...)
}

// Sign returns key's signature, by its suite, over the signed bytes of body under domain ([SignedBytes]). It
// refuses the zero Private, which is no key.
func Sign(key Private, domain string, body []byte) ([]byte, error) {
	if key.held == nil || key.pub.suite != Ed25519 || !key.pub.usable {
		return nil, errNoSigning
	}
	return ed25519Sign(key.held().key, SignedBytes(domain, key.pub.suite, body)), nil
}

// Verify reports whether sig is pub's signature, by pub's suite, over the signed bytes of body under domain
// ([SignedBytes]). A key that is not [Public.Usable] verifies nothing: one in a suite this package does not
// build, one whose bytes are not a key of its suite, and the zero Public. For [Ed25519] the signature is held
// to the suite's five rules (spec wire.md, The ed25519 suite). Verify never panics, whatever the lengths.
func Verify(pub Public, domain string, body, sig []byte) bool {
	if !pub.usable || pub.suite != Ed25519 {
		return false
	}
	return ed25519Verify(pub.point[:], SignedBytes(domain, pub.suite, body), sig)
}
