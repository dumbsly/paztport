// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/session"
)

// handshake is a handshake to change: v5.json's sessionReply case "entry-key form attested", read.
type handshake struct {
	req    session.Request
	reply  session.Reply
	wire   []byte // the reply's bytes
	pin    string // the server's policy key
	entry  string // the server's entry service
	now    int64
	signer keys.Private // the entry service's key, which signs the reply
	client keys.Private // the client's policy key
	server keys.Private // the server's policy key
}

func attestedHandshake(t *testing.T) handshake {
	t.Helper()
	v5 := vectors.Load(t, "v5.json")
	var c vectors.Node
	v5.Get("sessionReply").Each(func(name string, n vectors.Node) {
		if name == "entry-key form attested" {
			c = n.With(t)
		}
	})
	req, err := session.ReadRequest(c.Get("requestToken").Str())
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	wire := decode(t, c.Get("replyToken").Str())
	reply, err := session.ParseReply(wire)
	if err != nil {
		t.Fatalf("ParseReply: %v", err)
	}
	h := handshake{req: req, reply: reply, wire: wire, pin: pub(t, v5, c.Get("pin").Str()),
		entry: c.Get("serverEntry").Str(), now: c.Get("now").Int()}
	h.signer, _ = vectorkey.Vector(t, h.entry)
	h.client, _ = vectorkey.Vector(t, "client-policy")
	h.server, _ = vectorkey.Vector(t, "server-policy")
	if got := session.CheckReply(wire, req, h.pin, h.entry, h.now, session.Requirement{}); got != session.Attested {
		t.Fatalf("the handshake's reply is %s", got)
	}
	return h
}

// sign returns reply, its session id derived again from req and signed by key, as its bytes.
func (h handshake) sign(t *testing.T, req session.Request, reply session.Reply, key keys.Private) []byte {
	t.Helper()
	id, ok := session.ID(req, reply.ServerRoot, reply.Nonce)
	if !ok {
		t.Fatal("ID: no session id")
	}
	reply.Sess = id
	signed, err := session.SignReply(reply, key)
	if err != nil {
		t.Fatalf("SignReply: %v", err)
	}
	b, err := signed.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	return b
}

// TestID checks the session id a handshake's messages give: the vector's own, the one DeriveID gives for
// their decoded parts, one for a root sig of any length, an empty one included, and none for a present root
// whose sig is not canonical base64url or a nonce of another length.
func TestID(t *testing.T) {
	h := attestedHandshake(t)
	id, ok := session.ID(h.req, h.reply.ServerRoot, h.reply.Nonce)
	if !ok || id != h.reply.Sess {
		t.Fatalf("ID = %q, %t; want the reply's %q", id, ok, h.reply.Sess)
	}
	derived, ok := session.DeriveID(decode(t, h.req.ClientRoot.Sig), decode(t, h.reply.ServerRoot.Sig),
		decode(t, h.req.Nonce), decode(t, h.reply.Nonce), h.req.ClientPolicyKey, h.req.ClientKeyring)
	if !ok || derived != id {
		t.Fatalf("DeriveID = %q, %t; want ID's %q", derived, ok, id)
	}
	if other, ok := session.ID(h.req, nil, h.reply.Nonce); ok && other == id {
		t.Fatal("ID gave a handshake without the server root the same id")
	}

	root := *h.reply.ServerRoot
	root.Sig = "!"
	if got, ok := session.ID(h.req, &root, h.reply.Nonce); ok {
		t.Errorf("ID took a server root whose sig does not decode, as %q", got)
	}
	// A root sig of any length has a hash, so the handshake has an id, each its own: one byte short, empty,
	// and much longer than any suite built here gives. None is the id of the handshake without the root.
	absent := h.req
	absent.ClientRoot = nil
	without, ok := session.ID(absent, h.reply.ServerRoot, h.reply.Nonce)
	if !ok {
		t.Fatal("ID: no id for a handshake with no client root")
	}
	ids := map[string]bool{id: true, without: true}
	sigBytes := decode(t, h.req.ClientRoot.Sig)
	for _, sig := range []string{b64.Encode(sigBytes[:63]), "", b64.Encode(bytes.Repeat(sigBytes, 40))} {
		req := h.req
		clientRoot := *req.ClientRoot
		clientRoot.Sig = sig
		req.ClientRoot = &clientRoot
		got, ok := session.ID(req, h.reply.ServerRoot, h.reply.Nonce)
		if !ok || ids[got] {
			t.Errorf("ID of a client root sig of %d characters = %q, %v; want an id of its own", len(sig), got, ok)
		}
		ids[got] = true
	}
	for _, sig := range []string{"A", h.req.ClientRoot.Sig[:85] + "B", h.req.ClientRoot.Sig + "="} {
		req := h.req
		clientRoot := *req.ClientRoot
		clientRoot.Sig = sig
		req.ClientRoot = &clientRoot
		if got, ok := session.ID(req, h.reply.ServerRoot, h.reply.Nonce); ok {
			t.Errorf("ID took a client root whose sig is not canonical base64url, as %q", got)
		}
	}
	if got, ok := session.ID(h.req, h.reply.ServerRoot, h.reply.Nonce[1:]); ok {
		t.Errorf("ID took a server nonce of another length, as %q", got)
	}
}

// signersByPub returns the private key of each of v5.json's keys, by its public key.
func signersByPub(t *testing.T, v5 vectors.Node) map[string]keys.Private {
	t.Helper()
	signers := map[string]keys.Private{}
	for _, name := range v5.With(t).Get("keys").Names() {
		priv, _ := vectorkey.Vector(t, name)
		signers[pub(t, v5, name)] = priv
	}
	return signers
}

// replace returns the canonical bytes of the object wire holds, its member name set to v, added when
// absent.
func replace(t *testing.T, wire []byte, name string, v json.Value) []byte {
	t.Helper()
	return edit(t, wire, name, &v)
}

// edit is replace, and takes the member out when v is nil.
func edit(t *testing.T, wire []byte, name string, v *json.Value) []byte {
	t.Helper()
	o, err := json.ReadWire(wire)
	if err != nil {
		t.Fatalf("ReadWire: %v", err)
	}
	members := slices.DeleteFunc(o.Members(), func(m json.Member) bool { return m.Name == name })
	if v != nil {
		members = append(members, json.Member{Name: name, Value: *v})
	}
	b, err := json.Wire(json.Obj(members...))
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	return b
}

// TestEmptyKeyringSig pins an asymmetry the spec makes: a reply whose serverKeyringSig is empty reads, and
// fails the check as BAD_SIGNATURE, since an empty text is a signature that does not verify; a request whose
// clientKeyringSig is empty does not read, and the server answers Invalid params.
func TestEmptyKeyringSig(t *testing.T) {
	h := attestedHandshake(t)
	wire := replace(t, h.wire, "serverKeyringSig", json.S(""))
	if _, err := session.ParseReply(wire); err != nil {
		t.Fatalf("ParseReply refused a reply with an empty serverKeyringSig: %v", err)
	}
	if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.BadSignature {
		t.Fatalf("CheckReply = %s, want %s", got, session.BadSignature)
	}

	req, err := h.req.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	if _, err := session.ParseRequest(replace(t, req, "clientKeyringSig", json.S(""))); err == nil {
		t.Fatal("ParseRequest read a request with an empty clientKeyringSig")
	}
	empty := h.req
	empty.ClientKeyringSig = ""
	if _, err := empty.Wire(); err == nil {
		t.Fatal("Wire wrote a request with an empty clientKeyringSig")
	}
}

// TestNullServerRoot checks an unsafe reply with no server root, in either form: it reads, keeps its null
// root through writing and signing, and is UNSAFE. The same reply saying "attested" fails the check, as
// does one whose request had no client root.
func TestNullServerRoot(t *testing.T) {
	h := attestedHandshake(t)
	policyForm := h.reply
	policyForm.ServerKeyringSig, policyForm.ServerKeyringNotAfter, policyForm.ServerReplyCert = nil, nil, nil
	for _, form := range []struct {
		name  string
		reply session.Reply
		key   keys.Private
	}{
		{"entry-key form", h.reply, h.signer},
		{"policy-key form", policyForm, h.server},
	} {
		t.Run(form.name, func(t *testing.T) {
			reply := form.reply
			reply.ServerRoot = nil
			reply.Status = session.StatusUnsafe
			wire := h.sign(t, h.req, reply, form.key)
			if !bytes.Contains(wire, []byte(`"serverRoot":null`)) {
				t.Fatalf("Wire wrote %s, without a null serverRoot", wire)
			}
			read, err := session.ParseReply(wire)
			if err != nil {
				t.Fatalf("ParseReply: %v", err)
			}
			if read.ServerRoot != nil {
				t.Fatalf("ParseReply read the root %+v from null", *read.ServerRoot)
			}
			roundTrip(t, read, wire, signerOf(read))
			if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.Unsafe {
				t.Fatalf("CheckReply = %s, want %s", got, session.Unsafe)
			}

			reply.Status = session.StatusAttested
			wire = h.sign(t, h.req, reply, form.key)
			got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{})
			if got != session.BadSignature {
				t.Fatalf("an attested reply with no server root: CheckReply = %s, want %s", got,
					session.BadSignature)
			}
		})
	}

	noRoot := h.req
	noRoot.ClientRoot = nil
	for status, want := range map[string]session.Check{
		session.StatusAttested: session.BadSignature,
		session.StatusUnsafe:   session.Unsafe,
	} {
		reply := h.reply
		reply.Status = status
		wire := h.sign(t, noRoot, reply, h.signer)
		if got := session.CheckReply(wire, noRoot, h.pin, h.entry, h.now, session.Requirement{}); got != want {
			t.Fatalf("a request with no client root, a reply %s: CheckReply = %s, want %s", status, got, want)
		}
	}
}

// TestSessionIDMismatch checks that a reply signed over another session id, or one that names a nonce
// that is not 16 bytes, so that there is no session id, fails as BAD_SIGNATURE, whatever its status: an
// unsafe reply is bound to the request as an attested one is.
func TestSessionIDMismatch(t *testing.T) {
	h := attestedHandshake(t)
	for _, status := range []string{session.StatusAttested, session.StatusUnsafe} {
		reply := h.reply
		reply.Status = status
		reply.Sess = b64.Encode(make([]byte, 32))
		signed, err := session.SignReply(reply, h.signer)
		if err != nil {
			t.Fatalf("SignReply: %v", err)
		}
		wire, err := signed.Wire()
		if err != nil {
			t.Fatalf("Wire: %v", err)
		}
		if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.BadSignature {
			t.Fatalf("another session id, %s: CheckReply = %s, want %s", status, got, session.BadSignature)
		}
	}

	// With no session id, not even an empty sess matches.
	for _, sess := range []string{h.reply.Sess, ""} {
		reply := h.reply
		reply.Nonce = b64.Encode(make([]byte, 15))
		reply.Sess = sess
		signed, err := session.SignReply(reply, h.signer)
		if err != nil {
			t.Fatalf("SignReply: %v", err)
		}
		wire, err := signed.Wire()
		if err != nil {
			t.Fatalf("Wire: %v", err)
		}
		if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.BadSignature {
			t.Fatalf("a 15-byte nonce, sess %q: CheckReply = %s, want %s", sess, got, session.BadSignature)
		}
	}
}

// TestUnsafeReplyServerRoot checks that an unsafe reply's server root, when there is one, must verify under
// the pin as an attested reply's must: a root signed by the entry key fails as BAD_SIGNATURE.
func TestUnsafeReplyServerRoot(t *testing.T) {
	h := attestedHandshake(t)
	root := *h.reply.ServerRoot
	b, err := root.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	other, err := policy.SignRoot(b, root.RootID, root.NotAfter, h.signer)
	if err != nil {
		t.Fatalf("SignRoot: %v", err)
	}
	reply := h.reply
	reply.Status = session.StatusUnsafe
	wire := h.sign(t, h.req, reply, h.signer)
	if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.Unsafe {
		t.Fatalf("the unsafe reply as it is: CheckReply = %s, want %s", got, session.Unsafe)
	}
	reply.ServerRoot = &other
	wire = h.sign(t, h.req, reply, h.signer)
	if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.BadSignature {
		t.Fatalf("a server root signed by the entry key: CheckReply = %s, want %s", got, session.BadSignature)
	}
}

// TestCheckOrder checks that each step of the client's check outranks the next: a reply that fails two of
// them gives the earlier one's code.
func TestCheckOrder(t *testing.T) {
	h := attestedHandshake(t)
	other := pub(t, vectors.Load(t, "v5.json"), "client-policy")

	// Malformed, and naming another policy key.
	wire := replace(t, replace(t, h.wire, "serverPolicyKey", json.S(other)), "status", json.S("pending"))
	got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{})
	if got != session.MalformedReply {
		t.Fatalf("malformed and another key: CheckReply = %s, want %s", got, session.MalformedReply)
	}
	// Naming another policy key, and so signed by no key the pin allows.
	if got := session.CheckReply(h.wire, h.req, other, h.entry, h.now, session.Requirement{}); got != session.PinMismatch {
		t.Fatalf("another pin: CheckReply = %s, want %s", got, session.PinMismatch)
	}
	// A bad signature, on an unsafe reply.
	wire = replace(t, h.wire, "status", json.S(session.StatusUnsafe))
	if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.BadSignature {
		t.Fatalf("an unsafe reply signed as attested: CheckReply = %s, want %s", got, session.BadSignature)
	}
}

// TestAttestedOffline checks what the offline reading adds to the live check: the client's own root and
// keyring verify under its policy key and are current at the time judged. Each request here gives the same
// session id, or a reply signed again for its own, so the live check still attests it.
func TestAttestedOffline(t *testing.T) {
	h := attestedHandshake(t)
	at := h.now
	if !session.AttestedOffline(h.wire, h.req, h.pin, h.entry, at) {
		t.Fatal("AttestedOffline = false for the attested handshake")
	}

	badRingSig := h.req
	badRingSig.ClientKeyringSig = h.req.ClientRoot.Sig
	moved := *h.req.ClientRoot
	moved.NotAfter++
	badRoot := h.req
	badRoot.ClientRoot = &moved
	for name, req := range map[string]session.Request{"keyring signature": badRingSig, "root signature": badRoot} {
		if got := session.CheckReply(h.wire, req, h.pin, h.entry, at, session.Requirement{}); got != session.Attested {
			t.Fatalf("%s: CheckReply = %s, want %s", name, got, session.Attested)
		}
		if session.AttestedOffline(h.wire, req, h.pin, h.entry, at) {
			t.Fatalf("%s: AttestedOffline = true for a client %s that does not verify", name, name)
		}
	}

	rootBytes, err := h.req.ClientRoot.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	root, err := policy.SignRoot(rootBytes, h.req.ClientRoot.RootID, at-1, h.client)
	if err != nil {
		t.Fatalf("SignRoot: %v", err)
	}
	expiredRoot := h.req
	expiredRoot.ClientRoot = &root
	ring, err := policy.SignKeyring(h.req.ClientKeyring, h.req.ClientPolicyKey, at-1, h.client)
	if err != nil {
		t.Fatalf("SignKeyring: %v", err)
	}
	expiredRing := session.NewRequest(h.req.ClientRoot, h.req.ClientPolicyKey, ring, h.req.Nonce)
	for name, req := range map[string]session.Request{"root": expiredRoot, "keyring": expiredRing} {
		wire := h.sign(t, req, h.reply, h.signer)
		if !session.AttestedOffline(wire, req, h.pin, h.entry, at-1) {
			t.Fatalf("a client %s at its notAfter: AttestedOffline = false", name)
		}
		if session.AttestedOffline(wire, req, h.pin, h.entry, at) {
			t.Fatalf("a client %s 1 ms after its notAfter: AttestedOffline = true", name)
		}
	}

	unsafe := h.reply
	unsafe.Status = session.StatusUnsafe
	if session.AttestedOffline(h.sign(t, h.req, unsafe, h.signer), h.req, h.pin, h.entry, at) {
		t.Fatal("AttestedOffline = true for an unsafe reply")
	}
}

// TestParseRequestRefuses checks each member's rule in reading a request, beyond the cases v5.json pins:
// each request here is the attested handshake's with one member changed.
func TestParseRequestRefuses(t *testing.T) {
	h := attestedHandshake(t)
	wire, err := h.req.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	for _, c := range []struct {
		name   string
		member string
		value  json.Value
	}{
		{"a client root that is a string", "clientRoot", json.S("root")},
		{"a client root with another member", "clientRoot", json.Obj(json.Member{Name: "rootId", Value: json.S("r")})},
		{"a policy key that is not a string", "clientPolicyKey", json.I(1)},
		{"a keyring that is not an object", "clientKeyring", json.S("pi")},
		{"a keyring with a key that is not a string", "clientKeyring", json.Obj(json.Member{Name: "pi", Value: json.I(1)})},
		{"a keyring window that is a string", "clientKeyringNotAfter", json.S("4102444800000")},
		{"a keyring window that is null", "clientKeyringNotAfter", json.Null()},
		{"a nonce that is not a string", "nonce", json.I(1)},
		{"a member the request does not have", "serverEntry", json.S("mcp-entry")},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := replace(t, wire, c.member, c.value)
			if _, err := session.ParseRequest(b); err == nil {
				t.Fatal("ParseRequest read it")
			}
			if _, err := session.ReadRequest(b64.Encode(b)); err == nil {
				t.Fatal("ReadRequest read it")
			}
		})
	}
	if _, err := session.ParseRequest(append(wire, '\n')); err == nil {
		t.Fatal("ParseRequest read a request followed by a newline")
	}
	if _, err := session.ReadRequest("!"); err == nil {
		t.Fatal("ReadRequest read a token that is not base64url")
	}
}

// TestParseReplyRefuses checks each member's rule in reading a reply, beyond the cases v5.json pins: each
// reply here is the attested handshake's with one member changed, and the client's check of it is
// MALFORMED_REPLY.
func TestParseReplyRefuses(t *testing.T) {
	h := attestedHandshake(t)
	for _, c := range []struct {
		name   string
		member string
		value  *json.Value // nil: the member removed
	}{
		{"a server root that is a string", "serverRoot", ptr(json.S("root"))},
		{"a policy key that is not a string", "serverPolicyKey", ptr(json.I(1))},
		{"a keyring that is not an object", "serverKeyring", ptr(json.S("mcp-entry"))},
		{"a keyring with a key that is not a string", "serverKeyring",
			ptr(json.Obj(json.Member{Name: "mcp-entry", Value: json.I(1)}))},
		{"a keyring signature that is not a string", "serverKeyringSig", ptr(json.I(1))},
		{"a keyring window that is a string", "serverKeyringNotAfter", ptr(json.S("4102444800000"))},
		{"a certificate that is a string", "serverReplyCert", ptr(json.S("cert"))},
		{"a certificate with no member", "serverReplyCert", ptr(json.Obj())},
		{"a nonce that is not a string", "nonce", ptr(json.I(1))},
		{"a session id that is not a string", "sess", ptr(json.I(1))},
		{"a status that is not a string", "status", ptr(json.I(1))},
		{"a status other than attested or unsafe", "status", ptr(json.S("pending"))},
		{"a disabled list that is not an array", "disabled", ptr(json.S("tool"))},
		{"a disabled list with a tool that is not a string", "disabled", ptr(json.Arr(json.S("tool"), json.I(1)))},
		{"a sig that is not a string", "sig", ptr(json.I(1))},
		{"no sig", "sig", nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := edit(t, h.wire, c.member, c.value)
			if _, err := session.ParseReply(b); err == nil {
				t.Fatal("ParseReply read it")
			}
			if got := session.CheckReply(b, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.MalformedReply {
				t.Fatalf("CheckReply = %s, want %s", got, session.MalformedReply)
			}
		})
	}
	newline := append(slices.Clone(h.wire), '\n')
	got := session.CheckReply(newline, h.req, h.pin, h.entry, h.now, session.Requirement{})
	if got != session.MalformedReply {
		t.Fatalf("a reply followed by a newline: CheckReply = %s, want %s", got, session.MalformedReply)
	}
	if got := session.CheckReply(nil, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != session.MalformedReply {
		t.Fatalf("no reply: CheckReply = %s, want %s", got, session.MalformedReply)
	}
}

func ptr(v json.Value) *json.Value { return &v }

// TestWritersRefuse checks that a request or reply built in code is written only when its reader would read
// what is written.
func TestWritersRefuse(t *testing.T) {
	h := attestedHandshake(t)
	requests := map[string]func(*session.Request){
		"a keyring name that is not a route node": func(r *session.Request) {
			r.ClientKeyring = map[string]string{"a/b": "key"}
		},
		"a keyring window outside [0, 2^53 - 1]": func(r *session.Request) { r.ClientKeyringNotAfter = -1 },
		"a nonce that is not valid UTF-8":        func(r *session.Request) { r.Nonce = "\xff" },
	}
	for name, change := range requests {
		req := h.req
		change(&req)
		if _, err := req.Wire(); err == nil {
			t.Errorf("Request.Wire wrote %s", name)
		}
	}
	window := int64(4102444800000)
	replies := map[string]func(*session.Reply){
		"a status other than attested or unsafe": func(r *session.Reply) { r.Status = "pending" },
		"a keyring name that is not a route node": func(r *session.Reply) {
			r.ServerKeyring = map[string]string{"..": "key"}
		},
		"a keyring signature without its window": func(r *session.Reply) { r.ServerKeyringNotAfter = nil },
		"a server root outside its window": func(r *session.Reply) {
			root := *r.ServerRoot
			root.NotAfter = -1
			r.ServerRoot = &root
		},
		"a certificate outside its window": func(r *session.Reply) {
			cert := *r.ServerReplyCert
			cert.NotAfter = -1
			r.ServerReplyCert = &cert
		},
		"a keyring window outside [0, 2^53 - 1]": func(r *session.Reply) {
			n := window + json.MaxSafe
			r.ServerKeyringNotAfter = &n
		},
		"extensions unsorted":             func(r *session.Reply) { r.Extensions = []string{"influence", "example"} },
		"extensions naming one twice":     func(r *session.Reply) { r.Extensions = []string{"example", "example"} },
		"extensions naming Example":       func(r *session.Reply) { r.Extensions = []string{"Example"} },
		"extensions naming the empty one": func(r *session.Reply) { r.Extensions = []string{""} },
	}
	for name, change := range replies {
		reply := h.reply
		change(&reply)
		if _, err := reply.Wire(); err == nil {
			t.Errorf("Reply.Wire wrote %s", name)
		}
		if _, err := reply.SigningBytes(keys.Ed25519); err == nil {
			t.Errorf("SigningBytes signed %s", name)
		}
		if _, err := session.SignReply(reply, h.signer); err == nil {
			t.Errorf("SignReply signed %s", name)
		}
	}
	if _, err := session.SignReply(h.reply, keys.Private{}); err == nil {
		t.Error("SignReply signed with no key")
	}
}

// signedAs returns wire, an object, signed by key over its every member but sig, whatever its members: a
// reply the writer would refuse, signed as a server could sign it.
func signedAs(t *testing.T, wire []byte, key keys.Private) []byte {
	t.Helper()
	body := edit(t, wire, "sig", nil)
	sig, err := keys.Sign(key, "paztport-session-reply\n", body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return replace(t, body, "sig", json.S(b64.Encode(sig)))
}

// signerOf returns the key text of the key reply's form names as its signer: the certificate's key in the
// entry-key form, and the server policy key otherwise.
func signerOf(reply session.Reply) string {
	if reply.ServerReplyCert != nil {
		return reply.ServerReplyCert.Key
	}
	return reply.ServerPolicyKey
}

// TestTheReplysSuiteLineIsSigned holds the reply's signature to the suite line of its signed bytes, in both
// forms. Each reply is the attested one with another sig, made by the genuine signer's key over bytes that
// differ from the reply's own in the suite line alone, so it fails for that line and nothing else: the control,
// signed over the reply's own bytes in the same way, is attested.
func TestTheReplysSuiteLineIsSigned(t *testing.T) {
	h := attestedHandshake(t)
	policyForm := h.reply
	policyForm.ServerKeyringSig, policyForm.ServerKeyringNotAfter, policyForm.ServerReplyCert = nil, nil, nil
	for _, form := range []struct {
		name   string
		reply  session.Reply
		signer string // the vector key that signs the form
	}{
		{"the entry-key form", h.reply, h.entry},
		{"the policy-key form", policyForm, "server-policy"},
	} {
		t.Run(form.name, func(t *testing.T) {
			own, err := form.reply.SigningBytes(keys.Ed25519)
			if err != nil {
				t.Fatal(err)
			}
			check := func(msg []byte) session.Check {
				r := form.reply
				r.Sig = vectorkey.RawSig(t, form.signer, msg)
				wire, err := r.Wire()
				if err != nil {
					t.Fatal(err)
				}
				return session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{})
			}
			if got := check(own); got != session.Attested {
				t.Fatalf("the control, signed over the reply's own bytes, is %s", got)
			}
			const prefix = "paztport-session-reply\n"
			noLine := append([]byte(prefix), bytes.TrimPrefix(own, []byte(prefix+"ed25519\n"))...)
			if len(noLine) != len(own)-len("ed25519\n") {
				t.Fatal("the reply's bytes do not open with the prefix and the suite line")
			}
			if got := check(noLine); got != session.BadSignature {
				t.Errorf("a reply signed over the bytes with no suite line is %s, want BAD_SIGNATURE", got)
			}
			other, err := form.reply.SigningBytes("mldsa44")
			if err != nil {
				t.Fatal(err)
			}
			if got := check(other); got != session.BadSignature {
				t.Errorf("a reply signed over another suite's line is %s, want BAD_SIGNATURE", got)
			}
		})
	}
}

// TestReplyExtensions checks the reply's extensions: each malformed form, though signed and attested, is
// MALFORMED_REPLY; a list changed after signing is BAD_SIGNATURE; and step 5, run only on a reply steps 1 to
// 4 attest, is EXTENSION_REQUIRED where the reply does not list every name the client requires, and gives
// way to every earlier step. The offline reading runs steps 1 to 4 only.
func TestReplyExtensions(t *testing.T) {
	h := attestedHandshake(t)
	if h.reply.Extensions == nil || len(h.reply.Extensions) != 0 {
		t.Fatalf("the handshake's reply lists %#v, want an empty list", h.reply.Extensions)
	}
	names := func(ns ...string) *json.Value {
		items := make([]json.Value, len(ns))
		for i, n := range ns {
			items[i] = json.S(n)
		}
		return ptr(json.Arr(items...))
	}
	none := session.Requirement{}
	// The policy-key form of the same reply, signed by the policy key: attested as it is, so that a row in this
	// form fails only by its extensions.
	policyForm := h.wire
	for _, member := range []string{"serverKeyringSig", "serverKeyringNotAfter", "serverReplyCert"} {
		policyForm = edit(t, policyForm, member, nil)
	}
	got := session.CheckReply(signedAs(t, policyForm, h.server), h.req, h.pin, h.entry, h.now, none)
	if got != session.Attested {
		t.Fatalf("the policy-key form of the handshake's reply: CheckReply = %s, want %s", got, session.Attested)
	}
	for _, c := range []struct {
		name       string
		value      *json.Value // nil: the member removed
		policyForm bool        // the policy-key form, signed by the policy key; otherwise the entry-key form
	}{
		{"no extensions", nil, false},
		{"extensions null", ptr(json.Null()), false},
		{"extensions not an array", ptr(json.S("example")), false},
		{"extensions holding a value that is not a string", ptr(json.Arr(json.I(1))), false},
		{"extensions unsorted", names("influence", "example"), false},
		{"extensions naming one twice", names("example", "example"), false},
		{"extensions naming Example", names("Example"), false},
		{"extensions naming the empty name", names(""), false},
		{"extensions naming a 33-character name", names(strings.Repeat("a", 33)), false},
		{"extensions unsorted, the policy-key form", names("influence", "example"), true},
	} {
		t.Run(c.name, func(t *testing.T) {
			wire := signedAs(t, edit(t, h.wire, "extensions", c.value), h.signer)
			if c.policyForm {
				wire = signedAs(t, edit(t, policyForm, "extensions", c.value), h.server)
			}
			if _, err := session.ParseReply(wire); err == nil {
				t.Fatal("ParseReply read it")
			}
			if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, none); got != session.MalformedReply {
				t.Fatalf("CheckReply = %s, want %s", got, session.MalformedReply)
			}
		})
	}

	// The writer's own list, the reply otherwise the handshake's.
	listing := func(status string, ns ...string) []byte {
		reply := h.reply
		reply.Status = status
		reply.Extensions = ns
		return h.sign(t, h.req, reply, h.signer)
	}
	influence := requirement(t, []string{"influence"}, false)
	two := requirement(t, []string{"influence", "example"}, false)
	changed := replace(t, listing(session.StatusAttested), "extensions", *names("influence"))
	otherPin := h.req.ClientPolicyKey
	tests := []struct {
		name  string
		reply []byte
		pin   string
		need  session.Requirement
		want  session.Check
	}{
		{"a list changed after signing", changed, h.pin, none, session.BadSignature},
		{"listing nothing, no requirement", listing(session.StatusAttested), h.pin, none, session.Attested},
		{"listing nothing, a requirement", listing(session.StatusAttested), h.pin, influence,
			session.ExtensionRequired},
		{"listing what is required", listing(session.StatusAttested, "influence"), h.pin, influence,
			session.Attested},
		{"listing more than is required", listing(session.StatusAttested, "example", "influence", "z-9"), h.pin,
			influence, session.Attested},
		{"listing one of two required", listing(session.StatusAttested, "influence"), h.pin, two,
			session.ExtensionRequired},
		{"listing two of two required", listing(session.StatusAttested, "example", "influence"), h.pin, two,
			session.Attested},
		{"unsafe, listing nothing, a requirement", listing(session.StatusUnsafe), h.pin, influence, session.Unsafe},
		{"under another pin, a requirement", listing(session.StatusAttested), otherPin, influence,
			session.PinMismatch},
		{"a list changed after signing, a requirement", changed, h.pin, influence, session.BadSignature},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := session.CheckReply(tt.reply, h.req, tt.pin, h.entry, h.now, tt.need); got != tt.want {
				t.Fatalf("CheckReply = %s, want %s", got, tt.want)
			}
		})
	}

	nothing := listing(session.StatusAttested)
	if !session.AttestedOffline(nothing, h.req, h.pin, h.entry, h.now) {
		t.Fatal("AttestedOffline = false for an attested reply listing nothing")
	}
	several := listing(session.StatusAttested, "example", "influence")
	read, err := session.ParseReply(several)
	if err != nil || !slices.Equal(read.Extensions, []string{"example", "influence"}) {
		t.Fatalf("ParseReply read %q, %v", read.Extensions, err)
	}
	roundTrip(t, read, several, signerOf(read))
}

// TestCheckAndReadReplyGivesTheReplyItChecked checks that CheckAndReadReply gives CheckReply's outcome and the
// reply it read: the reply as ParseReply reads it whatever the outcome once step 1 has read it, so a client reads
// a sound reply's listing, and an ExtensionRequired reply's, from the reply it checked; and the zero Reply where
// step 1 refused it.
func TestCheckAndReadReplyGivesTheReplyItChecked(t *testing.T) {
	h := attestedHandshake(t)
	listing := func(status string, ns ...string) []byte {
		reply := h.reply
		reply.Status = status
		reply.Extensions = ns
		return h.sign(t, h.req, reply, h.signer)
	}
	two := requirement(t, []string{"example", "influence"}, false)
	for _, c := range []struct {
		name  string
		reply []byte
		pin   string
		need  session.Requirement
		want  session.Check
		read  bool // whether the reply read at step 1
	}{
		{"attested", listing(session.StatusAttested, "example", "influence"), h.pin, two, session.Attested, true},
		{"unsafe", listing(session.StatusUnsafe, "influence"), h.pin, two, session.Unsafe, true},
		{"failing step 5", listing(session.StatusAttested, "influence"), h.pin, two, session.ExtensionRequired, true},
		{"under another pin", listing(session.StatusAttested, "influence"), h.req.ClientPolicyKey, two,
			session.PinMismatch, true},
		{"followed by a newline", append(listing(session.StatusAttested, "influence"), '\n'), h.pin, two,
			session.MalformedReply, false},
		{"no reply", nil, h.pin, two, session.MalformedReply, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			check, reply := session.CheckAndReadReply(c.reply, h.req, c.pin, h.entry, h.now, c.need)
			if check != c.want {
				t.Fatalf("CheckAndReadReply's check = %s, want %s", check, c.want)
			}
			if got := session.CheckReply(c.reply, h.req, c.pin, h.entry, h.now, c.need); got != check {
				t.Fatalf("CheckReply = %s, CheckAndReadReply %s", got, check)
			}
			want := session.Reply{}
			if c.read {
				var err error
				if want, err = session.ParseReply(c.reply); err != nil {
					t.Fatalf("ParseReply: %v", err)
				}
			}
			if !reflect.DeepEqual(reply, want) {
				t.Fatalf("CheckAndReadReply's reply = %+v, want %+v", reply, want)
			}
		})
	}
}

// TestNilExtensions checks that a reply built with no extensions is written as listing none, and reads back
// as an empty list.
func TestNilExtensions(t *testing.T) {
	h := attestedHandshake(t)
	reply := h.reply
	reply.Extensions = nil
	wire := h.sign(t, h.req, reply, h.signer)
	if !bytes.Equal(wire, h.wire) || !bytes.Contains(wire, []byte(`"extensions":[]`)) {
		t.Fatalf("a reply with nil Extensions wrote %s, want %s", wire, h.wire)
	}
}

// TestSignReplyReplacesSig checks that signing covers no earlier sig: a reply signed twice has one
// signature, the same both times.
func TestSignReplyReplacesSig(t *testing.T) {
	h := attestedHandshake(t)
	reply := h.reply
	reply.Sig = "earlier"
	again, err := session.SignReply(reply, h.signer)
	if err != nil || again.Sig != h.reply.Sig {
		t.Fatalf("SignReply signed %s, %v; want %s", again.Sig, err, h.reply.Sig)
	}
}

// TestNewRequest checks that a request built from the client's material writes the request it was read
// from, and keeps a copy of the root and keyring it was given.
func TestNewRequest(t *testing.T) {
	h := attestedHandshake(t)
	root := *h.req.ClientRoot
	kf := h.req.KeyringFile()
	if !kf.Verifies(h.req.ClientPolicyKey) {
		t.Fatal("the request's KeyringFile does not verify under its policy key")
	}
	want, err := h.req.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	req := session.NewRequest(&root, h.req.ClientPolicyKey, kf, h.req.Nonce)
	root.NotAfter = 0
	kf.Services["pi"] = "changed"
	got, err := req.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("NewRequest wrote %s, want %s", got, want)
	}

	unsafe := session.NewRequest(nil, h.req.ClientPolicyKey, h.req.KeyringFile(), h.req.Nonce)
	b, err := unsafe.Wire()
	if err != nil || !bytes.Contains(b, []byte(`"clientRoot":null`)) {
		t.Fatalf("a request with no root wrote %s, %v", b, err)
	}
	read, err := session.ParseRequest(b)
	if err != nil || read.ClientRoot != nil {
		t.Fatalf("ParseRequest read %+v, %v; want no client root", read.ClientRoot, err)
	}
}

// TestOpensSession checks what a request that reads must hold to open a session at all: a 16-byte nonce and,
// when it has a root, a root sig that is canonical base64url. The length of that sig is not looked at.
func TestOpensSession(t *testing.T) {
	h := attestedHandshake(t)
	if !session.OpensSession(h.req) {
		t.Fatal("OpensSession = false for the attested handshake's request")
	}
	noRoot := h.req
	noRoot.ClientRoot = nil
	if !session.OpensSession(noRoot) {
		t.Fatal("OpensSession = false for a request with no client root")
	}
	sig := func(s string) func(*session.Request) {
		return func(r *session.Request) {
			root := *r.ClientRoot
			root.Sig = s
			r.ClientRoot = &root
		}
	}
	for name, change := range map[string]func(*session.Request){
		"a 15-byte nonce":                           func(r *session.Request) { r.Nonce = b64.Encode(make([]byte, 15)) },
		"a 17-byte nonce":                           func(r *session.Request) { r.Nonce = b64.Encode(make([]byte, 17)) },
		"a nonce that is not base64url":             func(r *session.Request) { r.Nonce = r.Nonce + "=" },
		"a root signature with padding":             sig(h.req.ClientRoot.Sig + "="),
		"a root signature with non-zero spare bits": sig(h.req.ClientRoot.Sig[:85] + "B"),
		"a root signature of an impossible length":  sig("A"),
		"a policy key that is not UTF-8":            func(r *session.Request) { r.ClientPolicyKey = "\xff" },
		"a keyring key that is not UTF-8":           func(r *session.Request) { r.ClientKeyring = map[string]string{"pi": "\xff"} },
		"a keyring name that is not UTF-8":          func(r *session.Request) { r.ClientKeyring = map[string]string{"\xff": "k"} },
	} {
		req := h.req
		change(&req)
		if session.OpensSession(req) {
			t.Errorf("OpensSession = true for %s", name)
		}
	}
	// A root signature of the wrong length for its key's suite is one that does not verify, not a request that
	// opens no session: the session opens, and Status gives it as unsafe.
	pinned := []string{h.req.ClientPolicyKey}
	ownRing := policy.KeyringFile{NotAfter: h.now}
	if got := session.Status(h.req, h.reply.ServerRoot, ownRing, h.pin, pinned, h.now); got != session.StatusAttested {
		t.Fatalf("the status of the request the cases edit is %s", got)
	}
	for name, change := range map[string]func(*session.Request){
		"a 63-byte root signature": sig(b64.Encode(decode(t, h.req.ClientRoot.Sig)[:63])),
		"a 65-byte root signature": sig(b64.Encode(append(decode(t, h.req.ClientRoot.Sig), 0))),
		"an empty root signature":  sig(""),
	} {
		req := h.req
		change(&req)
		if !session.OpensSession(req) {
			t.Errorf("OpensSession = false for %s", name)
		}
		if got := session.Status(req, h.reply.ServerRoot, ownRing, h.pin, pinned, h.now); got != session.StatusUnsafe {
			t.Errorf("Status = %s for %s, want unsafe", got, name)
		}
	}
}

// TestNewNonce checks that a nonce is 16 bytes, as base64url, and fresh.
func TestNewNonce(t *testing.T) {
	a, b := session.NewNonce(), session.NewNonce()
	if n := decode(t, a); len(n) != 16 {
		t.Fatalf("NewNonce gave %d bytes", len(n))
	}
	if a == b {
		t.Fatal("NewNonce gave the same nonce twice")
	}
}

// TestDeriveIDLengths checks that each nonce must be exactly 16 bytes, or there is no id, and that a root
// signature of any length has one, an empty one included: the id takes its hash.
func TestDeriveIDLengths(t *testing.T) {
	sig, nonce := make([]byte, 64), make([]byte, 16)
	keyring := map[string]string{"pi": "k"}
	if _, ok := session.DeriveID(sig, sig, nonce, nonce, "p", keyring); !ok {
		t.Fatal("DeriveID refused parts of the right lengths")
	}
	if _, ok := session.DeriveID(nil, nil, nonce, nonce, "p", nil); !ok {
		t.Fatal("DeriveID refused absent roots and an empty keyring")
	}
	for _, n := range []int{0, 15, 17} {
		short := make([]byte, n)
		for name, parts := range map[string][4][]byte{
			"client nonce": {sig, sig, short, nonce},
			"server nonce": {sig, sig, nonce, short},
		} {
			if _, ok := session.DeriveID(parts[0], parts[1], parts[2], parts[3], "p", keyring); ok {
				t.Errorf("DeriveID took a %d-byte %s", n, name)
			}
		}
	}
	both, _ := session.DeriveID(sig, sig, nonce, nonce, "p", keyring)
	ids := map[string]string{both: "64-byte signatures"}
	for _, n := range []int{0, 63, 65, 2484} {
		other := make([]byte, n)
		for side, parts := range map[string][2][]byte{"client": {other, sig}, "server": {sig, other}} {
			id, ok := session.DeriveID(parts[0], parts[1], nonce, nonce, "p", keyring)
			if !ok {
				t.Errorf("DeriveID gave no id for a %d-byte %s root signature", n, side)
			}
			name := fmt.Sprintf("a %d-byte %s root signature", n, side)
			if was, dup := ids[id]; dup {
				t.Errorf("DeriveID gave %s the id of %s", name, was)
			}
			ids[id] = name
		}
	}
	if _, ok := session.DeriveID(sig, sig, nonce, nonce, "\xff", keyring); ok {
		t.Error("DeriveID took a policy key that is not UTF-8")
	}
	clientOnly, _ := session.DeriveID(sig, nil, nonce, nonce, "p", keyring)
	serverOnly, _ := session.DeriveID(nil, sig, nonce, nonce, "p", keyring)
	// A present root with an empty signature is not an absent root: the flags differ.
	emptyClient, _ := session.DeriveID([]byte{}, nil, nonce, nonce, "p", keyring)
	neither, _ := session.DeriveID(nil, nil, nonce, nonce, "p", keyring)
	if both == clientOnly || both == serverOnly || clientOnly == serverOnly || emptyClient == neither {
		t.Fatal("DeriveID gave one id for different roots present")
	}
	// The layout, written out: 0x02, flags, the hash of each root signature present, the nonces, the keys' hash.
	keys := sha256.Sum256([]byte(`{"clientKeyring":{"pi":"k"},"clientPolicyKey":"p"}`))
	c, s := sha256.Sum256(sig[:63]), sha256.Sum256(sig)
	want := sha256.Sum256(slices.Concat([]byte{0x02, 0x03}, c[:], s[:], nonce, nonce, keys[:]))
	if got, _ := session.DeriveID(sig[:63], sig, nonce, nonce, "p", keyring); got != b64.Encode(want[:]) {
		t.Fatalf("DeriveID = %s, want the hash of the spec's layout, %s", got, b64.Encode(want[:]))
	}
}

// TestStatus checks the server's status beyond the cases v5.json pins: no client root, no root of the
// server's own, an own root that does not verify under the server's own policy key, and no pinned client
// key.
func TestStatus(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	var c vectors.Node
	v5.Get("sessionStatus").Each(func(name string, n vectors.Node) {
		if name == "attested" {
			c = n.With(t)
		}
	})
	req, err := session.ReadRequest(c.Get("requestToken").Str())
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	root, err := policy.ParseRootFile([]byte(c.Get("serverRootFile").Str()))
	if err != nil {
		t.Fatalf("ParseRootFile: %v", err)
	}
	kf, err := policy.ParseKeyringFile([]byte(c.Get("serverKeyringFile").Str()))
	if err != nil {
		t.Fatalf("ParseKeyringFile: %v", err)
	}
	own, client := pub(t, v5, "server-policy"), pub(t, v5, "client-policy")
	now := c.Get("now").Int()
	if got := session.Status(req, &root, kf, own, []string{client}, now); got != session.StatusAttested {
		t.Fatalf("Status = %q for the attested case", got)
	}
	noRoot := req
	noRoot.ClientRoot = nil
	for name, got := range map[string]string{
		"no client root":                    session.Status(noRoot, &root, kf, own, []string{client}, now),
		"no root of its own":                session.Status(req, nil, kf, own, []string{client}, now),
		"its own root under another key":    session.Status(req, &root, kf, client, []string{client}, now),
		"its own policy key that is no key": session.Status(req, &root, kf, "key", []string{client}, now),
		"no pinned client key":              session.Status(req, &root, kf, own, nil, now),
	} {
		if got != session.StatusUnsafe {
			t.Errorf("%s: Status = %q, want unsafe", name, got)
		}
	}
}

// TestKeyringFile checks that a request's keyring is the one its fields present, so that its signature is
// checked over the request's own window.
func TestKeyringFile(t *testing.T) {
	h := attestedHandshake(t)
	kf := h.req.KeyringFile()
	if kf.Policy != h.req.ClientPolicyKey || kf.Sig != h.req.ClientKeyringSig ||
		kf.NotAfter != h.req.ClientKeyringNotAfter || len(kf.Services) != len(h.req.ClientKeyring) {
		t.Fatalf("KeyringFile = %+v, for the request %+v", kf, h.req)
	}
	moved := h.req
	moved.ClientKeyringNotAfter++
	if moved.KeyringFile().Verifies(h.req.ClientPolicyKey) {
		t.Fatal("a keyring whose window moved verifies")
	}
	kf.Services["pi"] = "changed"
	if !h.req.KeyringFile().Verifies(h.req.ClientPolicyKey) {
		t.Fatal("changing a KeyringFile's services changed the request's keyring")
	}
}

// TestCertificateForEntry checks that the certificate must be for the entry service the client configured,
// even when it names the key the keyring holds for that service.
func TestCertificateForEntry(t *testing.T) {
	h := attestedHandshake(t)
	key := h.reply.ServerKeyring[h.entry]
	for svc, want := range map[string]session.Check{h.entry: session.Attested, "github-tools": session.BadSignature} {
		cert, err := policy.IssueReplyCert(h.pin, svc, key, h.reply.ServerReplyCert.NotAfter, h.server)
		if err != nil {
			t.Fatalf("IssueReplyCert: %v", err)
		}
		reply := h.reply
		reply.ServerReplyCert = &cert
		wire := h.sign(t, h.req, reply, h.signer)
		if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != want {
			t.Errorf("a certificate for %s with the entry's key: CheckReply = %s, want %s", svc, got, want)
		}
	}
}

// TestKeysThatDifferOnlyInSuiteAreDifferentKeys checks that a key is compared as its text, suite and all. The
// same bytes named under another suite are another key: a certificate that names them for the entry service
// does not certify the keyring's entry key, though the policy key signed it and the entry key signed the
// reply, and a server that pinned them has not pinned the client's policy key.
func TestKeysThatDifferOnlyInSuiteAreDifferentKeys(t *testing.T) {
	h := attestedHandshake(t)
	entryKey := h.reply.ServerKeyring[h.entry]
	bare, found := strings.CutPrefix(entryKey, "ed25519.")
	if !found {
		t.Fatalf("the keyring's entry key %s is not an ed25519 key", entryKey)
	}
	relabelled := "mldsa44." + bare
	for _, c := range []struct {
		ring, cert string // the key the keyring holds for the entry service, and the key the certificate names
		want       session.Check
	}{
		{entryKey, entryKey, session.Attested},
		{entryKey, relabelled, session.BadSignature},
		{relabelled, entryKey, session.BadSignature},
	} {
		cert, err := policy.IssueReplyCert(h.pin, h.entry, c.cert, h.reply.ServerReplyCert.NotAfter, h.server)
		if err != nil {
			t.Fatalf("IssueReplyCert: %v", err)
		}
		services := maps.Clone(h.reply.ServerKeyring)
		services[h.entry] = c.ring
		ring, err := policy.SignKeyring(services, h.pin, *h.reply.ServerKeyringNotAfter, h.server)
		if err != nil {
			t.Fatalf("SignKeyring: %v", err)
		}
		if !cert.Verifies(h.pin) || !ring.Verifies(h.pin) {
			t.Fatalf("the certificate for %s or the keyring holding %s does not verify under the policy key", c.cert, c.ring)
		}
		reply := h.reply
		reply.ServerReplyCert, reply.ServerKeyring, reply.ServerKeyringSig = &cert, services, &ring.Sig
		wire := h.sign(t, h.req, reply, h.signer)
		if got := session.CheckReply(wire, h.req, h.pin, h.entry, h.now, session.Requirement{}); got != c.want {
			t.Errorf("a keyring holding %s and a certificate for %s: CheckReply = %s, want %s", c.ring, c.cert, got, c.want)
		}
	}

	v5 := vectors.Load(t, "v5.json")
	var c vectors.Node
	v5.Get("sessionStatus").Each(func(name string, n vectors.Node) {
		if name == "attested" {
			c = n.With(t)
		}
	})
	req, err := session.ReadRequest(c.Get("requestToken").Str())
	if err != nil {
		t.Fatalf("ReadRequest: %v", err)
	}
	root, err := policy.ParseRootFile([]byte(c.Get("serverRootFile").Str()))
	if err != nil {
		t.Fatalf("ParseRootFile: %v", err)
	}
	kf, err := policy.ParseKeyringFile([]byte(c.Get("serverKeyringFile").Str()))
	if err != nil {
		t.Fatalf("ParseKeyringFile: %v", err)
	}
	own, now := pub(t, v5, "server-policy"), c.Get("now").Int()
	clientBare, found := strings.CutPrefix(req.ClientPolicyKey, "ed25519.")
	if !found {
		t.Fatalf("the client's policy key %s is not an ed25519 key", req.ClientPolicyKey)
	}
	for pinned, want := range map[string]string{
		req.ClientPolicyKey:     session.StatusAttested,
		"mldsa44." + clientBare: session.StatusUnsafe,
	} {
		if got := session.Status(req, &root, kf, own, []string{pinned}, now); got != want {
			t.Errorf("a server that pinned %s: Status = %q, want %q", pinned, got, want)
		}
	}
}

// signed returns reply signed by key, as its bytes, its session id left as it is.
func signed(t *testing.T, reply session.Reply, key keys.Private) []byte {
	t.Helper()
	r, err := session.SignReply(reply, key)
	if err != nil {
		t.Fatalf("SignReply: %v", err)
	}
	b, err := r.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	return b
}

// TestResponseNotAfterOffline checks the limit on a response recorded under a reply: the server root's
// notAfter and, in the entry-key form, the server keyring's, once the server's signatures over them verify
// against the pin and the configured entry, judged at no time; and none otherwise.
func TestResponseNotAfterOffline(t *testing.T) {
	h := attestedHandshake(t)
	rootBytes, err := h.reply.ServerRoot.Bytes()
	if err != nil {
		t.Fatalf("Bytes: %v", err)
	}
	rootUntil := func(notAfter int64, key keys.Private) *policy.Root {
		root, err := policy.SignRoot(rootBytes, h.reply.ServerRoot.RootID, notAfter, key)
		if err != nil {
			t.Fatalf("SignRoot: %v", err)
		}
		return &root
	}
	// withRing gives r a keyring window and its signature by the vector key called signer, over the signed
	// bytes of the keyring naming the pin: the server policy key's own, or another key's, which the SDK's signer
	// refuses to make since it never verifies.
	withRing := func(r session.Reply, notAfter int64, signer string) session.Reply {
		msg, err := policy.KeyringSigningBytes(h.pin, r.ServerKeyring, notAfter)
		if err != nil {
			t.Fatalf("KeyringSigningBytes: %v", err)
		}
		sig := vectorkey.RawSig(t, signer, msg)
		r.ServerKeyringSig, r.ServerKeyringNotAfter = &sig, &notAfter
		return r
	}
	ringFirst := withRing(h.reply, h.now+1, "server-policy")
	ringFirst.ServerRoot = rootUntil(h.now+2, h.server)
	rootFirst := withRing(h.reply, h.now+2, "server-policy")
	rootFirst.ServerRoot = rootUntil(h.now+1, h.server)
	policyForm := h.reply
	policyForm.ServerKeyringSig, policyForm.ServerKeyringNotAfter, policyForm.ServerReplyCert = nil, nil, nil
	policyForm.ServerRoot = rootUntil(h.now+3, h.server)
	expired := withRing(h.reply, 2, "server-policy")
	expired.ServerRoot = rootUntil(1, h.server)
	unsafe := ringFirst
	unsafe.Status = session.StatusUnsafe
	unsafe.Disabled = []string{"tool"}
	otherSess := ringFirst
	otherSess.Sess = h.reply.Nonce

	limits := []struct {
		name  string
		reply []byte
		want  int64
	}{
		{"the keyring's window, the earlier", signed(t, ringFirst, h.signer), h.now + 1},
		{"the root's window, the earlier", signed(t, rootFirst, h.signer), h.now + 1},
		{"the policy-key form, the root's alone", signed(t, policyForm, h.server), h.now + 3},
		{"an unsafe reply", signed(t, unsafe, h.signer), h.now + 1},
		{"a session id for another request", signed(t, otherSess, h.signer), h.now + 1},
		{"expired material, judged at no time", signed(t, expired, h.signer), 1},
	}
	for _, tt := range limits {
		if got, ok := session.ResponseNotAfterOffline(tt.reply, h.pin, h.entry); !ok || got != tt.want {
			t.Errorf("%s: ResponseNotAfterOffline = %d, %t; want %d", tt.name, got, ok, tt.want)
		}
	}

	rootless := h.reply
	rootless.ServerRoot = nil
	policyRootless := policyForm
	policyRootless.ServerRoot = nil
	otherRoot := h.reply
	otherRoot.ServerRoot = rootUntil(h.now+1, h.client)
	otherRing := withRing(h.reply, h.now+1, "client-policy")
	unsigned := replace(t, h.wire, "serverKeyringNotAfter", json.I(h.now))
	shapeless := edit(t, edit(t, h.wire, "disabled", nil), "sig", nil)
	shapeless = signedAs(t, replace(t, shapeless, "sig", json.S("")), h.signer)
	none := []struct {
		name       string
		reply      []byte
		pin, entry string
	}{
		{"no server root", signed(t, rootless, h.signer), h.pin, h.entry},
		{"no server root, the policy-key form", signed(t, policyRootless, h.server), h.pin, h.entry},
		{"a server root another key signed", signed(t, otherRoot, h.signer), h.pin, h.entry},
		{"a server keyring another key signed", signed(t, otherRing, h.signer), h.pin, h.entry},
		{"a keyring window moved", unsigned, h.pin, h.entry},
		{"a signed reply the shape check refuses", shapeless, h.pin, h.entry},
		{"another pin", h.wire, h.req.ClientPolicyKey, h.entry},
		{"a pin that is not a key", h.wire, "AAAA", h.entry},
		{"another entry", h.wire, h.pin, "orders"},
		{"no reply", nil, h.pin, h.entry},
	}
	for _, tt := range none {
		if got, ok := session.ResponseNotAfterOffline(tt.reply, tt.pin, tt.entry); ok {
			t.Errorf("%s: ResponseNotAfterOffline = %d, want none", tt.name, got)
		}
	}
}
