// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"errors"
	"fmt"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
)

// notKeyText is the refusal of a member that must hold a key text and does not. It never quotes the value. A
// file refused for it is most often one written for an earlier wire version, which a file's reader says
// (malformedFile).
type notKeyText struct{ msg string }

func (e *notKeyText) Error() string { return e.msg }

// errNotKeyText refuses a member that must hold a key text and does not.
func errNotKeyText(member string) error {
	return &notKeyText{fmt.Sprintf("the member %q is not a key text (<suite>.<base64url>)", member)}
}

// signedBody returns the body the policy key signs for a statement of kind what: the canonical bytes of the
// object holding members and notAfter. It refuses a notAfter that is not a protocol integer, and a member the
// writer refuses, such as text that is not valid UTF-8.
func signedBody(what string, notAfter int64, members ...json.Member) ([]byte, error) {
	if notAfter < 0 || notAfter > json.MaxSafe {
		return nil, fmt.Errorf("paztport policy: a %s's notAfter is not an integer in [0, 2^53 - 1]", what)
	}
	members = append(members, json.Member{Name: "notAfter", Value: json.I(notAfter)})
	body, err := json.Wire(json.Obj(members...))
	if err != nil {
		return nil, fmt.Errorf("paztport policy: the %s has no signing bytes: %w", what, err)
	}
	return body, nil
}

// suiteOf returns the suite the key text policy names, for the signing bytes of a statement of kind what that
// holds its policy key. It refuses a policy that is not a key text: such a statement has no signing bytes.
func suiteOf(what, policy string) (string, error) {
	pub, err := keys.ParsePublic(policy)
	if err != nil {
		return "", fmt.Errorf("paztport policy: the %s has no signing bytes: its policy key is not a key text", what)
	}
	return pub.Suite(), nil
}

// sign returns key's signature over body, the body of a statement of kind what, under the statement's domain
// prefix, as base64url, as the statement's sig holds it. policy is the policy key text the statement names: it
// must be key's own public key, or the statement would name one key and be signed by another, and never verify.
func sign(what, domain, policy string, key keys.Private, body []byte) (string, error) {
	if key.Public().Text() != policy {
		return "", fmt.Errorf("paztport policy: can't sign the %s: its policy key is not the signing key's public key",
			what)
	}
	sig, err := keys.Sign(key, domain, body)
	if err != nil {
		return "", fmt.Errorf("paztport policy: can't sign the %s: %w", what, err)
	}
	return b64.Encode(sig), nil
}

// verifies reports whether sig, which must be canonical base64url, is the signature of pin, a policy key text,
// over body under domain, by the pin's suite. A pin that is not a key text, or cannot be used, verifies nothing.
func verifies(pin, domain string, body []byte, sig string) bool {
	pub, err := keys.ParsePublic(pin)
	if err != nil {
		return false
	}
	s, err := b64.Decode(sig)
	return err == nil && keys.Verify(pub, domain, body, s)
}

// keyTexts refuses services unless every value is a key text, naming the member and no service or key.
func keyTexts(services map[string]string, member string) error {
	for _, text := range services {
		if !keys.IsKeyText(text) {
			return &notKeyText{fmt.Sprintf(
				"the member %q holds a value that is not a key text (<suite>.<base64url>)", member)}
		}
	}
	return nil
}

var errServiceKey = errors.New("paztport policy: the keyring holds a service key that is not a key text")
