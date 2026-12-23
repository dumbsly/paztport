// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"errors"
	"fmt"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
)

const replyPrefix = "paztport-session-reply\n"

// The statuses a reply gives, and Status returns: the values of Reply.Status. They are untyped, as the
// field they fill is a string read from the wire.
const (
	// StatusAttested: the server attested the session.
	StatusAttested = "attested"
	// StatusUnsafe: the server opened an unsafe session.
	StatusUnsafe = "unsafe"
)

// Reply is the server's half of the handshake, signed.
//
// A reply is in the entry-key form when it carries ServerKeyringSig and ServerReplyCert, and Sig is then
// made by the key the certificate names, the server's entry service's own; it is in the policy-key form
// when it carries neither, and the server policy key makes Sig. The form is told only by which members
// are present, so each of the three entry-key form members, and the server root, is a pointer: nil when the
// reply has no such member (or, for the root, has null). A reply with one of the two form members and not
// the other is in neither form, and fails the client's check.
type Reply struct {
	// ServerRoot is the server's signed root, its notAfter inside it, or nil for null.
	ServerRoot *policy.Root
	// ServerPolicyKey is the server's policy public key, a key text, which the client pins.
	ServerPolicyKey string
	// ServerKeyring maps each of the server's services, a route node, to its public key, a key text.
	ServerKeyring map[string]string
	// ServerKeyringSig is the server policy key's signature over the keyring, in the entry-key form.
	ServerKeyringSig *string
	// ServerKeyringNotAfter is the window ServerKeyringSig was made over, present whenever it is.
	ServerKeyringNotAfter *int64
	// ServerReplyCert is the policy key's certificate for the entry service's key, in the entry-key form.
	ServerReplyCert *policy.ReplyCert
	// Nonce is 16 fresh random bytes from the server, as base64url.
	Nonce string
	// Sess is the session id: see ID.
	Sess string
	// Status is StatusAttested or StatusUnsafe.
	Status string
	// Disabled lists what the session refuses: the server's unsafe-session list in an unsafe session, and
	// nothing in an attested one.
	Disabled []string
	// Extensions lists the extensions the server acts on, sorted by UTF-16 code units, none twice; empty for none,
	// whatever the status (sessions.md, The reply).
	Extensions []string
	// Sig is the signature over every other member: see SigningBytes.
	Sig string
}

var (
	replyMembers = []string{"disabled", "extensions", "nonce", "serverKeyring", "serverPolicyKey", "serverRoot",
		"sess", "sig", "status"}
	// entryKeyMembers are the entry-key form's members, each present only in that form.
	entryKeyMembers = []string{"serverKeyringNotAfter", "serverKeyringSig", "serverReplyCert"}
)

// ParseReply reads a reply from its wire bytes. It refuses bytes that are not exactly the canonical bytes
// of one object with exactly a reply's members: serverRoot null or a signed root with exactly its members,
// string nonce, sess and sig, a serverPolicyKey that is a key text, a serverKeyring object naming each service
// by a route node, its every value a key text (keys.IsKeyText, grammar alone), status "attested" or "unsafe", a disabled array of strings, an extensions array of extension
// names, sorted, none twice, and, each only when present, a string serverKeyringSig beside a
// serverKeyringNotAfter, a serverKeyringNotAfter in [0, 2^53 - 1], and a serverReplyCert with exactly a reply
// certificate's members. A member whose value is null is present, so a null serverKeyringSig is refused, not
// taken as absent, and a reply without extensions, or with null there, does not read.
//
// It reads; it checks no signature. A serverKeyringSig that is a string, the empty string included, reads,
// and CheckReply finds that it does not verify.
func ParseReply(b []byte) (Reply, error) {
	v, err := json.ReadWire(b)
	if err != nil {
		return Reply{}, malformed("reply", err)
	}
	r, err := readReply(v)
	if err == nil {
		err = r.check()
	}
	if err != nil {
		return Reply{}, malformed("reply", err)
	}
	return r, nil
}

// readReply reads the members of reply v by their JSON types; check holds the rules beyond them.
func readReply(v json.Value) (Reply, error) {
	if err := json.Exactly(v, replyMembers, entryKeyMembers); err != nil {
		return Reply{}, err
	}
	var r Reply
	var err error
	if r.ServerRoot, err = readRoot(v, "serverRoot"); err != nil {
		return Reply{}, err
	}
	if r.ServerPolicyKey, err = json.String(v, "serverPolicyKey"); err != nil {
		return Reply{}, err
	}
	if r.ServerKeyring, err = readServices(v, "serverKeyring"); err != nil {
		return Reply{}, err
	}
	if _, ok := json.Field(v, "serverKeyringSig"); ok {
		sig, err := json.String(v, "serverKeyringSig")
		if err != nil {
			return Reply{}, err
		}
		r.ServerKeyringSig = &sig
	}
	if _, ok := json.Field(v, "serverKeyringNotAfter"); ok {
		notAfter, err := json.Integer(v, "serverKeyringNotAfter")
		if err != nil {
			return Reply{}, err
		}
		r.ServerKeyringNotAfter = &notAfter
	}
	if field, ok := json.Field(v, "serverReplyCert"); ok {
		b, err := json.Wire(field)
		if err != nil {
			return Reply{}, err
		}
		cert, err := policy.ParseReplyCert(b)
		if err != nil {
			return Reply{}, fmt.Errorf(`the member "serverReplyCert": %w`, err)
		}
		r.ServerReplyCert = &cert
	}
	if r.Nonce, err = json.String(v, "nonce"); err != nil {
		return Reply{}, err
	}
	if r.Sess, err = json.String(v, "sess"); err != nil {
		return Reply{}, err
	}
	if r.Status, err = json.String(v, "status"); err != nil {
		return Reply{}, err
	}
	if r.Disabled, err = readStrings(v, "disabled"); err != nil {
		return Reply{}, err
	}
	if r.Extensions, err = readStrings(v, "extensions"); err != nil {
		return Reply{}, err
	}
	if r.Sig, err = json.String(v, "sig"); err != nil {
		return Reply{}, err
	}
	return r, nil
}

// check holds the reply's rules beyond its members' JSON types, which a reader and a writer both apply.
func (r Reply) check() error {
	if r.Status != StatusAttested && r.Status != StatusUnsafe {
		return errors.New(`the member "status" is neither "attested" nor "unsafe"`)
	}
	if r.ServerKeyringSig != nil && r.ServerKeyringNotAfter == nil {
		return errors.New(`the member "serverKeyringSig" has no "serverKeyringNotAfter" beside it`)
	}
	// sessions.md, The reply: extension names, sorted by UTF-16 code units, none twice. Names are ASCII, so
	// strictly increasing as plain strings refuses both an unsorted pair and a name twice.
	for i, name := range r.Extensions {
		if !stamp.IsExtensionName(name) {
			return fmt.Errorf(`the member "extensions" holds %q, not an extension name`, name)
		}
		if i > 0 && name <= r.Extensions[i-1] {
			return errors.New(`the member "extensions" is unsorted or names one twice`)
		}
	}
	if !keys.IsKeyText(r.ServerPolicyKey) {
		return errors.New(`the member "serverPolicyKey" is not a key text (<suite>.<base64url>)`)
	}
	if err := routeNodes(r.ServerKeyring, "serverKeyring"); err != nil {
		return err
	}
	return keyTexts(r.ServerKeyring, "serverKeyring")
}

// Wire returns the reply's wire bytes, its canonical bytes: Sig with every other member. It refuses a
// reply ParseReply would refuse. A reply ParseReply read writes back to exactly the bytes it was read from.
func (r Reply) Wire() ([]byte, error) {
	b, err := r.wire(true)
	if err != nil {
		return nil, fmt.Errorf("paztport session: the reply can't be written: %w", err)
	}
	return b, nil
}

// SigningBytes returns the bytes the reply's Sig covers under a key in the suite called suite (sessions.md,
// The reply):
//
//	utf8("paztport-session-reply\n") || utf8(suite) || 0x0A || utf8(JCS(reply without sig))
//
// with suite the suite of the key that signs, the entry service's in the entry-key form and the server policy
// key's in the policy-key form, and the body every member but sig, with a null root as null, a nil Extensions
// as [], and each entry-key form member exactly when present. For a reply ParseReply read, the body is the
// bytes received less sig. It refuses a reply Wire refuses.
func (r Reply) SigningBytes(suite string) ([]byte, error) {
	b, err := r.wire(false)
	if err != nil {
		return nil, fmt.Errorf("paztport session: the reply has no signing bytes: %w", err)
	}
	return keys.SignedBytes(replyPrefix, suite, b), nil
}

// SignReply returns r signed with key, replacing any Sig it has: the entry service's key in the entry-key
// form, the server policy key in the policy-key form. The signature vouches for whatever the reply says, so
// a server sets r.Status to StatusAttested only when the function Status returns it.
func SignReply(r Reply, key keys.Private) (Reply, error) {
	body, err := r.wire(false)
	if err != nil {
		return Reply{}, fmt.Errorf("paztport session: the reply has no signing bytes: %w", err)
	}
	sig, err := keys.Sign(key, replyPrefix, body)
	if err != nil {
		return Reply{}, fmt.Errorf("paztport session: can't sign the reply: %w", err)
	}
	r.Sig = b64.Encode(sig)
	return r, nil
}

// wire returns the reply's canonical bytes, with or without sig.
func (r Reply) wire(withSig bool) ([]byte, error) {
	if err := r.check(); err != nil {
		return nil, err
	}
	root, err := rootValue(r.ServerRoot)
	if err != nil {
		return nil, err
	}
	members := []json.Member{
		{Name: "serverRoot", Value: root},
		{Name: "serverPolicyKey", Value: json.S(r.ServerPolicyKey)},
		{Name: "serverKeyring", Value: stringMap(r.ServerKeyring)},
		{Name: "nonce", Value: json.S(r.Nonce)},
		{Name: "sess", Value: json.S(r.Sess)},
		{Name: "status", Value: json.S(r.Status)},
		{Name: "disabled", Value: stringArray(r.Disabled)},
		{Name: "extensions", Value: stringArray(r.Extensions)},
	}
	if r.ServerKeyringSig != nil {
		members = append(members, json.Member{Name: "serverKeyringSig", Value: json.S(*r.ServerKeyringSig)})
	}
	if r.ServerKeyringNotAfter != nil {
		members = append(members, json.Member{Name: "serverKeyringNotAfter", Value: json.I(*r.ServerKeyringNotAfter)})
	}
	if r.ServerReplyCert != nil {
		b, err := r.ServerReplyCert.Wire()
		if err != nil {
			return nil, err
		}
		cert, err := json.ReadWire(b)
		if err != nil {
			return nil, err
		}
		members = append(members, json.Member{Name: "serverReplyCert", Value: cert})
	}
	if withSig {
		members = append(members, json.Member{Name: "sig", Value: json.S(r.Sig)})
	}
	return json.Wire(json.Obj(members...))
}

// readStrings reads o's member name, an array of strings.
func readStrings(o json.Value, name string) ([]string, error) {
	v, _ := json.Field(o, name)
	if v.Kind() != json.KindArray {
		return nil, fmt.Errorf("the member %q is not an array", name)
	}
	items := v.Items()
	out := make([]string, len(items))
	for i, item := range items {
		if item.Kind() != json.KindString {
			return nil, fmt.Errorf("the member %q holds a value that is not a string", name)
		}
		out[i] = item.Str()
	}
	return out, nil
}

// stringArray returns ss as an array.
func stringArray(ss []string) json.Value {
	items := make([]json.Value, len(ss))
	for i, s := range ss {
		items[i] = json.S(s)
	}
	return json.Arr(items...)
}
