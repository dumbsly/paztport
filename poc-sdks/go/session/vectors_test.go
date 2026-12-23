// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package session_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/session"
)

// TestRequestVectors replays v5.json's sessionRequest cases: each token is read as the server reads it,
// and is OK, MALFORMED or NO_SESSION. A request that does not read is MALFORMED. One that reads writes back to
// exactly its bytes, ParseRequest reads those bytes as ReadRequest reads the token, and it opens a session
// (OpensSession) when the case says OK and none when it says NO_SESSION.
func TestRequestVectors(t *testing.T) {
	cases := counted(t, vectors.Load(t, "v5.json"), "sessionRequest", 16)
	seen := map[string]int{}
	cases.Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
			tok := c.Get("requestToken").Str()
			wire := decode(t, tok)
			req, err := session.ReadRequest(tok)
			_, parseErr := session.ParseRequest(wire)
			expected := c.Get("expected").Str()
			seen[expected]++
			switch expected {
			case "OK", "NO_SESSION":
				if err != nil || parseErr != nil {
					t.Fatalf("ReadRequest: %v; ParseRequest: %v", err, parseErr)
				}
				got, err := req.Wire()
				if err != nil || !bytes.Equal(got, wire) {
					t.Fatalf("Wire = %s, %v; want the bytes read, %s", got, err, wire)
				}
				if opens := session.OpensSession(req); opens != (expected == "OK") {
					t.Fatalf("OpensSession = %v, for a case that expects %s", opens, expected)
				}
			case "MALFORMED":
				if err == nil || parseErr == nil {
					t.Fatalf("ReadRequest: %v; ParseRequest: %v; want both refused", err, parseErr)
				}
			default:
				t.Fatalf("the case expects %q", expected)
			}
		})
	})
	if seen["OK"] == 0 || seen["MALFORMED"] == 0 || seen["NO_SESSION"] == 0 {
		t.Fatalf("the cases expect %v; want OK, MALFORMED and NO_SESSION among them", seen)
	}
}

// TestReplyVectors replays v5.json's sessionReply cases: the client's check of each reply against the
// request it sent, its pin and its entry service at now, with the extensions the case requires (none when it
// gives none) and no switch, and the offline reading of the same handshake at the same time, which runs steps
// 1 to 4 only: attested exactly when the live check is ATTESTED or EXTENSION_REQUIRED. A reply that reads
// writes back to exactly its bytes, its signing bytes are those bytes less sig, and one whose signature the
// check accepts is signed again by the key that signed it, which reproduces its sig since Ed25519 is
// deterministic.
func TestReplyVectors(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	signers := signersByPub(t, v5)
	seen := map[session.Check]int{}
	counted(t, v5, "sessionReply", 73).Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
			req, err := session.ReadRequest(c.Get("requestToken").Str())
			if err != nil {
				t.Fatalf("ReadRequest: %v", err)
			}
			wire := decode(t, c.Get("replyToken").Str())
			pin := pub(t, v5, c.Get("pin").Str())
			entry, now := c.Get("serverEntry").Str(), c.Get("now").Int()
			var requires []string
			if c.Has("requires") {
				requires = c.Get("requires").Strs()
			}
			need, err := session.NewRequirement(requires, false)
			if err != nil {
				t.Fatalf("NewRequirement: %v", err)
			}
			want := session.Check(c.Get("expected").Str())
			seen[want]++

			if got := session.CheckReply(wire, req, pin, entry, now, need); got != want {
				t.Fatalf("CheckReply = %s, want %s", got, want)
			}
			attested := want == session.Attested || want == session.ExtensionRequired
			if got := session.AttestedOffline(wire, req, pin, entry, now); got != attested {
				t.Fatalf("AttestedOffline = %v, want %v", got, attested)
			}

			reply, err := session.ParseReply(wire)
			if (err != nil) != (want == session.MalformedReply) {
				t.Fatalf("ParseReply: %v, for a case that expects %s", err, want)
			}
			if err != nil {
				return
			}
			key := reply.ServerPolicyKey
			if reply.ServerReplyCert != nil {
				key = reply.ServerReplyCert.Key
			}
			roundTrip(t, reply, wire, key)
			if attested || want == session.Unsafe {
				again, err := session.SignReply(reply, signers[key])
				if err != nil || again.Sig != reply.Sig {
					t.Fatalf("SignReply signed %s, %v; want %s", again.Sig, err, reply.Sig)
				}
			}
		})
	})
	for _, check := range []session.Check{session.Attested, session.Unsafe, session.MalformedReply,
		session.PinMismatch, session.BadSignature, session.ExtensionRequired} {
		if seen[check] == 0 {
			t.Errorf("no case expects %s", check)
		}
	}
}

// TestSessionRequirement replays v5.json's sessionRequirement cases: what a client that requires the case's
// extensions, with or without its switch, may do after the outcome check, JSON null for no reply checked, of a
// reply listing listed.
func TestSessionRequirement(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	seen := map[bool]int{}
	counted(t, v5, "sessionRequirement", 18).Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
			need, err := session.NewRequirement(c.Get("requires").Strs(), c.Get("continueWithout").Bool())
			if err != nil {
				t.Fatalf("NewRequirement: %v", err)
			}
			var check session.Check
			if n := c.Get("check"); !n.IsNull() {
				check = session.Check(n.Str())
			}
			e := c.Get("expected")
			want := session.Calls{Calls: e.Get("calls").Bool(), Requires: e.Get("requires").Strs()}
			seen[want.Calls]++
			got := need.CallsAfter(check, c.Get("listed").Strs())
			if got.Calls != want.Calls || !slices.Equal(got.Requires, want.Requires) {
				t.Fatalf("CallsAfter = %+v, want %+v", got, want)
			}
		})
	})
	if seen[true] == 0 || seen[false] == 0 {
		t.Fatalf("the cases expect calls %v; want both true and false among them", seen)
	}
}

// roundTrip checks that reply, read from wire, writes back to exactly wire, and that its signing bytes under
// the suite of signer, the key text of the key its form names, are the session reply prefix, that suite's line
// and wire's value less sig, written again: every member as received.
func roundTrip(t *testing.T, reply session.Reply, wire []byte, signer string) {
	t.Helper()
	got, err := reply.Wire()
	if err != nil || !bytes.Equal(got, wire) {
		t.Fatalf("Wire = %s, %v; want the bytes read, %s", got, err, wire)
	}
	v, err := json.ReadWire(wire)
	if err != nil {
		t.Fatalf("ReadWire: %v", err)
	}
	var unsigned []json.Member
	for _, m := range v.Members() {
		if m.Name != "sig" {
			unsigned = append(unsigned, m)
		}
	}
	body, err := json.Wire(json.Obj(unsigned...))
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	signerKey, err := keys.ParsePublic(signer)
	if err != nil {
		t.Fatalf("a reply that reads names a signer that is not a key text: %v", err)
	}
	msg, err := reply.SigningBytes(signerKey.Suite())
	want := append([]byte("paztport-session-reply\n"+signerKey.Suite()+"\n"), body...)
	if err != nil || !bytes.Equal(msg, want) {
		t.Fatalf("SigningBytes = %q, %v; want %q", msg, err, want)
	}
}

// TestStatusVectors replays v5.json's sessionStatus cases: the server's status for each request at now,
// against its own root and keyring, read from their files, its policy key and the client keys it pinned.
func TestStatusVectors(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	seen := map[string]int{}
	counted(t, v5, "sessionStatus", 16).Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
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
			own := pub(t, v5, c.Get("serverPolicyKey").Str())
			if !kf.Verifies(own) {
				t.Fatal("the server's keyring does not verify under its policy key")
			}
			var pinned []string
			c.Get("pinned").Each(func(_ string, name vectors.Node) { pinned = append(pinned, pub(t, v5, name.Str())) })
			want := c.Get("expected").Str()
			seen[want]++
			if got := session.Status(req, &root, kf, own, pinned, c.Get("now").Int()); got != want {
				t.Fatalf("Status = %q, want %q", got, want)
			}
		})
	})
	if seen[session.StatusAttested] == 0 || seen[session.StatusUnsafe] == 0 {
		t.Fatalf("the cases expect %v; want attested and unsafe among them", seen)
	}
}

// TestDeriveIDVectors replays v5.json's fixedInputs, each length consecutive bytes from start, and the
// deriveSessionId cases built from them, a null root signature being an absent root.
func TestDeriveIDVectors(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	inputs := map[string][]byte{}
	section(t, v5, "fixedInputs").Counted(5).Each(func(name string, in vectors.Node) {
		b := make([]byte, in.Get("length").Int())
		for i := range b {
			b[i] = byte(in.Get("start").Int() + int64(i))
		}
		if got := b64.Encode(b); got != in.Get("encoded").Str() {
			t.Fatalf("fixedInputs.%s encodes as %s, want %s", name, got, in.Get("encoded").Str())
		}
		inputs[name] = b
	})
	d := section(t, v5, "deriveSessionId")
	policyKey := d.Get("keys").Get("clientPolicyKey").Str()
	keyring := map[string]string{}
	d.Get("keys").Get("clientKeyring").Each(func(svc string, key vectors.Node) { keyring[svc] = key.Str() })
	section(t, d, "cases").Counted(5).Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
			sig := func(member string) []byte {
				if n := c.Get(member); !n.IsNull() {
					return inputs[n.Str()]
				}
				return nil
			}
			got, ok := session.DeriveID(sig("clientRootSig"), sig("serverRootSig"), inputs["clientNonce"],
				inputs["serverNonce"], policyKey, keyring)
			if !ok || got != c.Get("expected").Str() {
				t.Fatalf("DeriveID = %s, %v; want %s", got, ok, c.Get("expected").Str())
			}
		})
	})
}

// counted returns file's member name, as section does, failing the test unless it holds want cases: a replay of
// a file that has gained cases the replay does not know of fails.
func counted(t testing.TB, file vectors.Node, name string, want int) vectors.Node {
	t.Helper()
	n := section(t, file, name)
	if n.Len() != want {
		t.Fatalf("vectors: %s has %d cases, want %d", name, n.Len(), want)
	}
	return n
}

// section returns file's member name, failing the test unless it is there and not empty, so that a replay
// can't pass by replaying nothing.
func section(t testing.TB, file vectors.Node, name string) vectors.Node {
	t.Helper()
	n := file.With(t).Get(name)
	if n.Len() == 0 {
		t.Fatalf("vectors: %s is empty", name)
	}
	return n
}

// decode returns the bytes of token tok.
func decode(t *testing.T, tok string) []byte {
	t.Helper()
	b, err := b64.Decode(tok)
	if err != nil {
		t.Fatalf("a token that does not decode: %v", err)
	}
	return b
}

// pub returns the key text v5.json gives the name: a key of the file's own, as its pub, or one of otherKeys, which
// are not its keys: a vector key's bytes under a suite no implementation builds, bytes that are not a key, or
// text that is not a key text.
func pub(t *testing.T, v5 vectors.Node, name string) string {
	t.Helper()
	v5 = v5.With(t)
	if v5.Get("keys").Has(name) {
		return v5.Get("keys").Get(name).Get("pub").Str()
	}
	return v5.Get("otherKeys").Get(name).Str()
}
