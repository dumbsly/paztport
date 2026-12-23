// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// now is the fixture's clock.
const now int64 = 1767225600000

// setup is one request to a verifier: the stamps to sign into its chain, edits made to them before and
// after signing, the verifier's Config and the rest of the Input. The fixture is the mesh policy of
// v5.json: gateway, then orders, calling payment, each attaching the empty block, sent with no blocks token.
type setup struct {
	t      *testing.T
	stamps []stamp.Stamp                 // nil for no chain
	pre    []func(i int, s *stamp.Stamp) // before signing, once prev links to the stamp before
	post   []func(i int, s *stamp.Stamp) // after signing
	wire   func([]byte) []byte           // on the chain's wire bytes, if set
	// committed is the token of the proof the signer of the stamp whose rcv ends the route sent, and so commits
	// to: the last stamp of a call, the one before it of a response. nil is a signer that sent none. It starts
	// as the proof the request carries; a test that changes in.Proof alone changes what arrived, not what was
	// signed for.
	committed *string
	cfg       verify.Config
	in        verify.Input
}

func ptr(s string) *string { return &s }

// send makes tok the proof the request's signer sent: the proof that arrives, and the one its stamp commits to.
// nil is a signer that sent none.
func (s *setup) send(tok *string) {
	s.in.Proof, s.committed = tok, tok
}

// mesh returns the fixture's setup, which verifies OK.
func mesh(t *testing.T) *setup {
	t.Helper()
	p := vectors.Load(t, "v5.json").Get("policies").Get("mesh")
	root, err := b64.Decode(p.Get("root").Str())
	if err != nil {
		t.Fatal(err)
	}
	return &setup{
		t:         t,
		committed: ptr(p.Get("proofTokens").Get("gateway/orders/payment").Str()),
		stamps: []stamp.Stamp{
			{Svc: "gateway", Inst: "gw-1", RID: "rid-1", TS: now - 1500, Rcv: "orders", Bind: "bind-0"},
			{Svc: "orders", Inst: "ord-1", RID: "rid-1", TS: now - 500, Rcv: "payment", Bind: "bind-1"},
		},
		cfg: verify.Config{
			Keyrings: []verify.PinnedKeyring{{
				Keys:     policy.Keyring{"gateway": pub(t, "gateway"), "orders": pub(t, "orders"), "pi": pub(t, "pi")},
				NotAfter: 4102444800000,
			}},
			Roots:          []verify.PinnedRoot{{Root: root, RootID: p.Get("rootId").Str(), NotAfter: 4102444800000}},
			PolicyNotAfter: 4102444800000,
			AllowedOrigins: []string{"gateway"},
			Nonces:         verify.NewMemoryNonceCache(verify.NonceTTLMs),
			Now:            func() int64 { return now },
			CallMaxAgeMs:   verify.CallMaxAgeMs,
			RunMaxAgeMs:    verify.RunMaxAgeMs,
		},
		in: verify.Input{
			ExpectedBind:    ptr("bind-1"),
			Proof:           ptr(p.Get("proofTokens").Get("gateway/orders/payment").Str()),
			Receiver:        "payment",
			ReceiverInRoute: true,
			NonceKey:        ptr("rid-1|orders|req"),
		},
	}
}

func pub(t *testing.T, name string) keys.Public {
	_, pub := vectorkey.Vector(t, name)
	return pub
}

// commitment returns the commitment a stamp holds to the proof whose token is tok: "" for nil.
func commitment(t *testing.T, tok *string) string {
	t.Helper()
	if tok == nil {
		return ""
	}
	p, err := policy.ReadProof(*tok)
	if err != nil {
		t.Fatalf("the proof to commit to does not read: %v", err)
	}
	c, err := policy.CommitProof(&p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// prevOf returns the link to the stamp whose sig is sig.
func prevOf(t *testing.T, sig string) string {
	t.Helper()
	prev, err := stamp.PrevOf(sig)
	if err != nil {
		t.Fatal(err)
	}
	return prev
}

// edit changes stamp i before it is signed.
func (s *setup) edit(i int, f func(*stamp.Stamp)) {
	s.pre = append(s.pre, func(j int, st *stamp.Stamp) {
		if j == i {
			f(st)
		}
	})
}

// tamper changes stamp i after it is signed.
func (s *setup) tamper(i int, f func(*stamp.Stamp)) {
	s.post = append(s.post, func(j int, st *stamp.Stamp) {
		if j == i {
			f(st)
		}
	})
}

// token signs the setup's stamps, each with its own service's key (pi's for a service with none), and
// returns the chain's token.
func (s *setup) token(t *testing.T) string {
	t.Helper()
	c := make(stamp.Chain, len(s.stamps))
	committing := len(s.stamps) - 1
	if !s.in.ReceiverInRoute {
		committing--
	}
	for i, st := range s.stamps {
		if i > 0 {
			st.Prev = prevOf(t, c[i-1].Sig)
		}
		if i == committing {
			st.Proof = commitment(t, s.committed)
		}
		for _, f := range s.pre {
			f(i, &st)
		}
		name := st.Svc
		if !slices.Contains([]string{"gateway", "orders", "pi", "session"}, name) {
			name = "pi"
		}
		priv, _ := vectorkey.Vector(t, name)
		signed, err := stamp.Sign(st, priv)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		for _, f := range s.post {
			f(i, &signed)
		}
		c[i] = signed
	}
	b, err := c.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	if s.wire != nil {
		b = s.wire(b)
	}
	return b64.Encode(b)
}

// attach makes each stamp i commit to bs[i] and sends bs as the blocks token, as an honest hop does.
func (s *setup) attach(t *testing.T, bs ...stamp.Block) {
	t.Helper()
	for i, b := range bs {
		s.edit(i, func(st *stamp.Stamp) { st.Ext = b.Commit() })
	}
	s.in.Blocks = blocksToken(t, bs...)
}

// blocksToken returns the token of bs.
func blocksToken(t *testing.T, bs ...stamp.Block) *string {
	t.Helper()
	tok, err := stamp.Blocks(bs).Token()
	if err != nil {
		t.Fatal(err)
	}
	return &tok
}

// block returns the block naming each extension in items with its items, requiring requires.
func block(t *testing.T, items map[string][]string, requires ...string) stamp.Block {
	t.Helper()
	b, err := stamp.NewBlock(items, requires)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// example is a block naming the made-up extension example with two items, as v5.json's cases do.
func example(t *testing.T) stamp.Block {
	return block(t, map[string][]string{"example": {`{"note":"n1"}`, "7"}})
}

// settings returns extension settings acting on actsOn and carrying any name.
func settings(t *testing.T, actsOn ...string) verify.Extensions {
	t.Helper()
	e, err := verify.NewExtensions(actsOn)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// allowing returns extension settings acting on actsOn and carrying only allowed.
func allowing(t *testing.T, actsOn, allowed []string) verify.Extensions {
	t.Helper()
	e, err := verify.NewExtensionsAllowing(actsOn, allowed)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// full verifies the setup's request once and returns the result, its hand-over included.
func (s *setup) full(t *testing.T) verify.Result {
	t.Helper()
	in := s.in
	if s.stamps != nil {
		in.Chain = ptr(s.token(t))
	}
	r, err := verify.New(s.cfg).Verify(t.Context(), in)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return r
}

// run verifies the setup's request once, and returns the result less its hand-over, once bare has checked it.
func (s *setup) run(t *testing.T) verify.Result {
	t.Helper()
	return bare(t, s.full(t))
}

// bare checks that r carries a hand-over exactly when it is OK, a verified one, and returns r without it, so that
// a test compares the rest with ==.
func bare(t *testing.T, r verify.Result) verify.Result {
	t.Helper()
	if (r.HandOver != nil) != r.OK() {
		t.Fatalf("a %s result has the hand-over %v", r.Reason, r.HandOver)
	}
	if r.HandOver != nil && !r.HandOver.Verified() {
		t.Fatal("an OK result hands over items as not verified")
	}
	r.HandOver = nil
	return r
}

// named returns the result the spec names for code: no one for POLICY_EXPIRED; with a peer, the peer;
// without one, the last stamp for OK and for a call's PATH_NOT_ALLOWED, and no one otherwise: not for a
// response's PATH_NOT_ALLOWED, and not for PROOF_MISMATCH.
func (s *setup) named(code reason.Code) verify.Result {
	r := verify.Result{Reason: code}
	switch {
	case code == reason.PolicyExpired:
	case s.in.Peer != nil:
		r.SuspectSvc, r.SuspectInst = s.in.Peer.Svc, s.in.Peer.Inst
	case code == reason.OK, code == reason.PathNotAllowed && s.in.ReceiverInRoute:
		r.SuspectSvc, r.SuspectInst = "orders", "ord-1"
	}
	return r
}

// A fault breaks one check of the live order.
type fault struct {
	name string
	code reason.Code
	make func(*setup)
}

// faults are one or more for each check of the live order, in its order.
var faults = []fault{
	{"policy expired", reason.PolicyExpired, func(s *setup) { s.cfg.PolicyNotAfter = now - 1 }},
	{"policy window below 0", reason.PolicyExpired, func(s *setup) {
		s.cfg.PolicyNotAfter = -1
		s.cfg.Now = func() int64 { return -2 }
	}},
	{"policy window past 2^53 - 1", reason.PolicyExpired, func(s *setup) { s.cfg.PolicyNotAfter = 1 << 53 }},
	{"no chain", reason.ChainMissing, func(s *setup) { s.stamps = nil }},
	{"an empty chain token", reason.ChainMissing, func(s *setup) {
		s.stamps = nil
		s.in.Chain = ptr("")
	}},
	{"a stamp of version 3", reason.ChainMissing, func(s *setup) {
		s.wire = func(b []byte) []byte { return bytes.Replace(b, []byte(`"v":5`), []byte(`"v":3`), 1) }
	}},
	{"a stamp of version 4", reason.ChainMissing, func(s *setup) {
		s.wire = func(b []byte) []byte { return bytes.Replace(b, []byte(`"v":5`), []byte(`"v":4`), 1) }
	}},
	{"a stamp with no proof member", reason.ChainMissing, func(s *setup) {
		s.wire = func(b []byte) []byte { return bytes.Replace(b, []byte(`"proof":"",`), nil, 1) }
	}},
	{"an origin not allowed", reason.BadOrigin, func(s *setup) { s.cfg.AllowedOrigins = []string{"orders"} }},
	{"no origins allowed", reason.BadOrigin, func(s *setup) { s.cfg.AllowedOrigins = nil }},
	{"a bad signature", reason.BadSignature, func(s *setup) { s.tamper(1, func(st *stamp.Stamp) { st.Inst = "ord-2" }) }},
	{"a bad origin signature", reason.BadSignature, func(s *setup) { s.tamper(0, func(st *stamp.Stamp) { st.TS++ }) }},
	{"a sig of 63 bytes", reason.BadSignature, func(s *setup) {
		s.tamper(1, func(st *stamp.Stamp) { st.Sig = b64.Encode(make([]byte, 63)) })
	}},
	{"no key for a signer", reason.BadSignature, func(s *setup) { delete(s.cfg.Keyrings[0].Keys, "orders") }},
	{"another service's key", reason.BadSignature, func(s *setup) {
		s.cfg.Keyrings[0].Keys["orders"] = pub(s.t, "pi")
	}},
	{"a signer whose only key is in a suite the SDK does not implement", reason.BadSignature, func(s *setup) {
		s.cfg.Keyrings[0].Keys["orders"] = relabelled(s.t, "orders")
	}},
	{"a signer whose only key is ed25519 bytes that are not a key", reason.BadSignature, func(s *setup) {
		text := pub(s.t, "orders").Text()
		short, err := keys.ParsePublic(text[:len(text)-2] + "g")
		if err != nil || short.Usable() {
			s.t.Fatalf("the short key reads %v and is usable %v", err, short.Usable())
		}
		s.cfg.Keyrings[0].Keys["orders"] = short
	}},
	{"a broken link", reason.BrokenLink, func(s *setup) { s.edit(1, func(st *stamp.Stamp) { st.Prev = "AAAA" }) }},
	{"a prev that is the sig before in full", reason.BrokenLink, func(s *setup) {
		// The origin is signed first and is the same each time, so its sig is known before the edit runs.
		origin := mesh(s.t)
		tok, _ := stamp.ReadChain(origin.token(s.t))
		s.edit(1, func(st *stamp.Stamp) { st.Prev = tok[0].Sig })
	}},
	{"an origin with a prev", reason.BrokenLink, func(s *setup) { s.edit(0, func(st *stamp.Stamp) { st.Prev = "AAAA" }) }},
	{"an inner rcv for another hop", reason.BindingMismatch, func(s *setup) {
		s.edit(0, func(st *stamp.Stamp) { st.Rcv = "payment" })
	}},
	{"a chain for another receiver", reason.BindingMismatch, func(s *setup) { s.in.Receiver = "billing" }},
	{"another rid", reason.RIDMismatch, func(s *setup) { s.edit(1, func(st *stamp.Stamp) { st.RID = "rid-2" }) }},
	{"another rid at the origin", reason.RIDMismatch, func(s *setup) {
		s.edit(0, func(st *stamp.Stamp) { st.RID = "rid-2" })
	}},
	{"another session", reason.SessionUnknown, func(s *setup) { s.cfg.Sess = "sess-1" }},
	{"a stamp in another session", reason.SessionUnknown, func(s *setup) {
		s.edit(0, func(st *stamp.Stamp) { st.Sess = "sess-1" })
	}},
	{"a stale call", reason.Expired, func(s *setup) { s.cfg.Now = func() int64 { return now + verify.CallMaxAgeMs } }},
	{"another binding", reason.BindingMismatch, func(s *setup) { s.in.ExpectedBind = ptr("bind-0") }},
	{"no expected binding", reason.BindingMismatch, func(s *setup) { s.in.ExpectedBind = nil }},
	{"the proof dropped on the way", reason.ProofMismatch, func(s *setup) { s.in.Proof = nil }},
	{"the proof swapped for another route's", reason.ProofMismatch, func(s *setup) {
		s.in.Proof = ptr(otherProof(s.t))
	}},
	{"a proof beside a stamp that commits to none", reason.ProofMismatch, func(s *setup) { s.committed = nil }},
	{"a proof that does not read, beside a stamp that commits", reason.ProofMismatch, func(s *setup) {
		s.in.Proof = ptr(unreadableProof(s.t))
	}},
	{"a proof token that is not base64url, beside a stamp that commits", reason.ProofMismatch, func(s *setup) {
		s.in.Proof = ptr("*")
	}},
	{"blocks that are JSON null", reason.ExtensionMismatch, func(s *setup) { s.in.Blocks = ptr("bnVsbA") }},
	{"an empty blocks token", reason.ExtensionMismatch, func(s *setup) { s.in.Blocks = ptr("") }},
	{"a block the stamp does not commit to", reason.ExtensionMismatch, func(s *setup) {
		s.in.Blocks = blocksToken(s.t, stamp.EmptyBlock, example(s.t))
	}},
	{"a name not allowed", reason.ExtensionNotAllowed, func(s *setup) {
		s.attach(s.t, stamp.EmptyBlock, block(s.t, map[string][]string{"other": {}}))
		s.cfg.Extensions = allowing(s.t, nil, []string{"example"})
	}},
	{"a requirement not acted on", reason.ExtensionRequired, func(s *setup) {
		s.attach(s.t, stamp.EmptyBlock, block(s.t, nil, "example"))
	}},
	{"another peer", reason.PeerMismatch, func(s *setup) { s.in.Peer = &verify.Peer{Svc: "search", Inst: "10.0.0.9"} }},
	{"a peer with no svc", reason.PeerMismatch, func(s *setup) { s.in.Peer = &verify.Peer{} }},
	{"no nonce key", reason.Replay, func(s *setup) { s.in.NonceKey = nil }},
	{"a cache that forgets too soon", reason.Replay, func(s *setup) {
		s.cfg.Nonces = verify.NewMemoryNonceCache(verify.NonceTTLMs - 1)
	}},
	{"a key already spent", reason.Replay, func(s *setup) {
		c := verify.NewMemoryNonceCache(verify.NonceTTLMs)
		if _, err := c.SeenBefore(s.t.Context(), "rid-1|orders|req", now); err != nil {
			s.t.Fatal(err)
		}
		s.cfg.Nonces = c
	}},
	{"no proof, and none committed to", reason.PathNotAllowed, func(s *setup) { s.in.Proof, s.committed = nil, nil }},
	{"a proof that does not read, beside a stamp that commits to none", reason.PathNotAllowed, func(s *setup) {
		s.in.Proof, s.committed = ptr(unreadableProof(s.t)), nil
	}},
	{"another route's proof, as its signer committed to it", reason.PathNotAllowed, func(s *setup) {
		s.in.Proof, s.committed = ptr(otherProof(s.t)), ptr(otherProof(s.t))
	}},
	{"a route the proof does not prove", reason.PathNotAllowed, func(s *setup) { s.in.ReceiverInRoute = false }},
	{"a proof for another tree", reason.PathNotAllowed, func(s *setup) { s.cfg.Roots[0].RootID = "v0" }},
}

// relabelled returns the vector key called name under the suite mldsa44, which no SDK builds: its service's key
// still, and one that verifies nothing.
func relabelled(t *testing.T, name string) keys.Public {
	t.Helper()
	key, err := keys.ParsePublic(vectorkey.Relabel(t, pub(t, name).Text(), "mldsa44"))
	if err != nil || key.Usable() {
		t.Fatalf("the relabelled key reads %v and is usable %v", err, key.Usable())
	}
	return key
}

// otherProof returns the token of a valid proof for another route than the fixture's, under another policy: the
// ops policy's proof of gateway/orders#createOrder.
func otherProof(t *testing.T) string {
	t.Helper()
	return vectors.Load(t, "v5.json").Get("policies").Get("ops").Get("proofTokens").Get("gateway/orders#createOrder").Str()
}

// unreadableProof returns a token that is base64url of JSON and fails step 1 of the proof checks: the fixture's
// proof with its dirs one letter short. It is no proof received.
func unreadableProof(t *testing.T) string {
	t.Helper()
	tok := vectors.Load(t, "v5.json").Get("policies").Get("mesh").Get("proofTokens").Get("gateway/orders/payment").Str()
	p, err := policy.ReadProof(tok)
	if err != nil {
		t.Fatal(err)
	}
	w, err := p.Wire()
	if err != nil {
		t.Fatal(err)
	}
	short := bytes.Replace(w, []byte(`"dirs":"`+p.Dirs+`"`), []byte(`"dirs":"`+p.Dirs[1:]+`"`), 1)
	if bytes.Equal(short, w) {
		t.Fatal("the edit did not apply")
	}
	bad := b64.Encode(short)
	if _, err := policy.ReadProof(bad); err == nil {
		t.Fatal("the proof with dirs one short reads")
	}
	return bad
}

// TestOK pins the fixture: it verifies, and names its last signer.
func TestOK(t *testing.T) {
	s := mesh(t)
	if got, want := s.run(t), s.named(reason.OK); got != want {
		t.Fatalf("Verify = %+v, want %+v", got, want)
	}
}

// TestEachCheck breaks each check alone, and expects its code and the spec's naming: without a peer, only
// OK and PATH_NOT_ALLOWED name the last stamp; with one, every result but POLICY_EXPIRED names the peer.
func TestEachCheck(t *testing.T) {
	peers := map[string]*verify.Peer{"no peer": nil, "a peer": {Svc: "orders", Inst: "10.0.0.7"}}
	for name, peer := range peers {
		t.Run(name, func(t *testing.T) {
			for _, f := range faults {
				t.Run(f.name, func(t *testing.T) {
					s := mesh(t)
					s.in.Peer = peer
					f.make(s)
					if got, want := s.run(t), s.named(f.code); got != want {
						t.Fatalf("Verify = %+v, want %+v", got, want)
					}
				})
			}
		})
	}
}

// TestOrder breaks two adjacent checks of the live order at once, for each pair, and expects the first.
func TestOrder(t *testing.T) {
	byName := map[string]fault{}
	for _, f := range faults {
		byName[f.name] = f
	}
	pairs := [][2]string{
		{"policy expired", "no chain"},
		{"policy expired", "a bad signature"},
		{"a stamp of version 3", "an origin not allowed"},
		{"an origin not allowed", "a bad signature"},
		{"a bad signature", "an inner rcv for another hop"},
		{"a broken link", "an inner rcv for another hop"},
		{"a broken link", "a chain for another receiver"},
		{"an inner rcv for another hop", "another rid"},
		{"another rid", "another session"},
		{"another session", "a stale call"},
		{"a stale call", "another binding"},
		{"a stale call", "the proof dropped on the way"},
		{"another binding", "the proof dropped on the way"},
		{"another binding", "a proof beside a stamp that commits to none"},
		{"another binding", "an empty blocks token"},
		{"another binding", "a requirement not acted on"},
		{"the proof dropped on the way", "an empty blocks token"},
		{"the proof dropped on the way", "a block the stamp does not commit to"},
		{"the proof dropped on the way", "a name not allowed"},
		{"the proof dropped on the way", "a requirement not acted on"},
		{"the proof swapped for another route's", "another peer"},
		{"the proof dropped on the way", "another peer"},
		{"the proof dropped on the way", "no nonce key"},
		{"the proof dropped on the way", "a cache that forgets too soon"},
		{"the proof dropped on the way", "a key already spent"},
		{"a proof that does not read, beside a stamp that commits", "a proof for another tree"},
		{"an empty blocks token", "another peer"},
		{"a block the stamp does not commit to", "another peer"},
		{"a name not allowed", "another peer"},
		{"a requirement not acted on", "another peer"},
		{"another peer", "no nonce key"},
		{"another peer", "a cache that forgets too soon"},
		{"another peer", "a key already spent"},
		{"another peer", "no proof, and none committed to"},
		{"no nonce key", "no proof, and none committed to"},
		{"a key already spent", "no proof, and none committed to"},
		{"a key already spent", "another route's proof, as its signer committed to it"},
	}
	for _, p := range pairs {
		first, second := byName[p[0]], byName[p[1]]
		if first.make == nil || second.make == nil {
			t.Fatalf("no fault named %q or %q", p[0], p[1])
		}
		t.Run(p[0]+", then "+p[1], func(t *testing.T) {
			s := mesh(t)
			second.make(s)
			first.make(s)
			if got, want := s.run(t), s.named(first.code); got != want {
				t.Fatalf("Verify = %+v, want %+v", got, want)
			}
		})
	}
}

// TestSignatureThenLink pins check 3's loop: each stamp's signature, then its link, before the next stamp.
func TestSignatureThenLink(t *testing.T) {
	third := stamp.Stamp{Svc: "pi", Inst: "pi-1", RID: "rid-1", TS: now - 100, Rcv: "payment", Bind: "bind-2"}
	tests := []struct {
		name string
		code reason.Code
		make func(*setup)
	}{
		{"a broken link before a bad signature", reason.BrokenLink, func(s *setup) {
			s.edit(1, func(st *stamp.Stamp) { st.Prev = "AAAA" })
			s.tamper(2, func(st *stamp.Stamp) { st.Inst = "pi-2" })
		}},
		{"a bad signature before a broken link", reason.BadSignature, func(s *setup) {
			s.tamper(1, func(st *stamp.Stamp) { st.Inst = "ord-2" })
			s.edit(2, func(st *stamp.Stamp) { st.Prev = "AAAA" })
		}},
		{"a bad signature and a broken link on one stamp", reason.BadSignature, func(s *setup) {
			s.edit(1, func(st *stamp.Stamp) { st.Prev = "AAAA" })
			s.tamper(1, func(st *stamp.Stamp) { st.Inst = "ord-2" })
		}},
		{"a bad signature after a wrong inner rcv", reason.BadSignature, func(s *setup) {
			s.edit(0, func(st *stamp.Stamp) { st.Rcv = "pi" })
			s.tamper(2, func(st *stamp.Stamp) { st.Inst = "pi-2" })
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.stamps[1].Rcv = "pi"
			s.stamps = append(s.stamps, third)
			s.in.ExpectedBind = ptr("bind-2")
			tt.make(s)
			if got := s.run(t); got.Reason != tt.code {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestFreshness pins check 7's four bounds, each inclusive.
func TestFreshness(t *testing.T) {
	const call, run = verify.CallMaxAgeMs, verify.RunMaxAgeMs
	tests := []struct {
		name         string
		origin, last int64 // the stamps' ts, as offsets from now
		code         reason.Code
	}{
		{"the last stamp a call window old", -call, -call, reason.OK},
		{"the last stamp past the call window", -call - 1, -call - 1, reason.Expired},
		{"the last stamp a call window ahead", call, call, reason.OK},
		{"the last stamp past a call window ahead", call, call + 1, reason.Expired},
		{"the origin a run window old", -run, 0, reason.OK},
		{"the origin past the run window", -run - 1, 0, reason.Expired},
		{"the origin a call window ahead", call, 0, reason.OK},
		{"the origin past a call window ahead", call + 1, 0, reason.Expired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.stamps[0].TS = now + tt.origin
			s.stamps[1].TS = now + tt.last
			if got := s.run(t); got.Reason != tt.code {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestFreshnessAtExtremeClocks checks that check 7's arithmetic is exact: a clock at either end of int64
// is never fresh for stamps at ts 0, though a wrapped difference would be.
func TestFreshnessAtExtremeClocks(t *testing.T) {
	tests := []struct {
		name string
		now  int64
		code reason.Code
	}{
		// A clock past every window the policy can have fails check 0 first.
		{"now = 2^63 - 1", math.MaxInt64, reason.PolicyExpired},
		{"now = -2^63", math.MinInt64, reason.Expired},
		{"now = -2^63 + 1", math.MinInt64 + 1, reason.Expired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.stamps[0].TS = 0
			s.stamps[1].TS = 0
			s.cfg.Now = func() int64 { return tt.now }
			if got := s.run(t); got.Reason != tt.code {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestNegativeWindows checks that a negative call window is never met, and that a negative run window is
// not met by an origin at now. (By the spec's words, an origin ahead of now is held to the call window
// only, so a negative run window does not refuse it.)
func TestNegativeWindows(t *testing.T) {
	for _, edit := range []func(*verify.Config){
		func(c *verify.Config) { c.CallMaxAgeMs = -1 },
		func(c *verify.Config) { c.CallMaxAgeMs = math.MinInt64 },
		func(c *verify.Config) { c.RunMaxAgeMs = -1 },
	} {
		s := mesh(t)
		for i := range s.stamps {
			s.stamps[i].TS = now
		}
		edit(&s.cfg)
		if got := s.run(t); got.Reason != reason.Expired {
			t.Fatalf("Verify = %+v, want EXPIRED", got)
		}
	}
}

// TestBinding pins check 8: the last stamp's bind equals the expected binding, "" included, and an
// absent expected binding matches nothing.
func TestBinding(t *testing.T) {
	tests := []struct {
		name     string
		bind     string
		expected *string
		code     reason.Code
	}{
		{"the binding", "bind-1", ptr("bind-1"), reason.OK},
		{"an empty binding", "", ptr(""), reason.OK},
		{"an empty binding, none expected", "", nil, reason.BindingMismatch},
		{"another binding than the empty one", "bind-1", ptr(""), reason.BindingMismatch},
		{"the empty binding for another", "", ptr("bind-1"), reason.BindingMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.stamps[1].Bind = tt.bind
			s.in.ExpectedBind = tt.expected
			if got := s.run(t); got.Reason != tt.code {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestRoute pins check 12's proof handling: the route is judged on the proof its last signer sent, and
// committed to. Each case is a request as its signer sent it, so each reaches check 12, and names that signer.
func TestRoute(t *testing.T) {
	s := mesh(t)
	p, err := policy.ReadProof(*s.in.Proof)
	if err != nil {
		t.Fatal(err)
	}
	relabelled := p
	relabelled.RootID = "v0"
	other, err := relabelled.Token()
	if err != nil {
		t.Fatal(err)
	}
	// Step 3's faults: a proof that reads, as a proof received must, and proves nothing.
	short := p
	short.LeafSalt = b64.Encode(make([]byte, 15))
	shortSalt, err := short.Token()
	if err != nil {
		t.Fatal(err)
	}
	odd := p
	odd.Siblings = slices.Clone(p.Siblings)
	odd.Siblings[0] = "not base64url"
	oddSibling, err := odd.Token()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name  string
		proof *string
		code  reason.Code
	}{
		{"the route's proof", s.in.Proof, reason.OK},
		{"no proof", nil, reason.PathNotAllowed},
		{"a proof naming another tree", &other, reason.PathNotAllowed},
		{"another route's proof", ptr(otherProof(t)), reason.PathNotAllowed},
		{"a proof with a salt of 15 bytes", &shortSalt, reason.PathNotAllowed},
		{"a proof with a sibling that is not base64url", &oddSibling, reason.PathNotAllowed},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.send(tt.proof)
			if got, want := s.run(t), s.named(tt.code); got != want {
				t.Fatalf("Verify = %+v, want %+v", got, want)
			}
		})
	}
}

// TestAProofThatDoesNotReadIsNoProofReceived pins what an unreadable proof is beside each kind of stamp
// (verification.md, HTTP requests and responses): no proof received, so PROOF_MISMATCH where the last stamp
// commits to one, and PATH_NOT_ALLOWED, naming the last signer, where it holds "". The two halves differ only in
// what the stamp holds.
func TestAProofThatDoesNotReadIsNoProofReceived(t *testing.T) {
	for name, tok := range map[string]string{
		"dirs one short":              unreadableProof(t),
		"an empty object":             b64.Encode([]byte("{}")),
		"an empty token":              "",
		"a token not base64url":       "*",
		"a token that is not JSON":    b64.Encode([]byte("not json")),
		"a token with a fifth member": fifthMember(t),
	} {
		s := mesh(t)
		s.in.Proof = &tok
		if got, want := s.run(t), (verify.Result{Reason: reason.ProofMismatch}); got != want {
			t.Errorf("%s beside a stamp that commits: Verify = %+v, want %+v", name, got, want)
		}
		s = mesh(t)
		s.in.Proof, s.committed = &tok, nil
		want := verify.Result{Reason: reason.PathNotAllowed, SuspectSvc: "orders", SuspectInst: "ord-1"}
		if got := s.run(t); got != want {
			t.Errorf("%s beside a stamp that holds none: Verify = %+v, want %+v", name, got, want)
		}
	}
}

// fifthMember returns the token of the fixture's proof with a member a proof does not have, in JCS order.
func fifthMember(t *testing.T) string {
	t.Helper()
	tok := *mesh(t).in.Proof
	w, err := b64.Decode(tok)
	if err != nil {
		t.Fatal(err)
	}
	with := bytes.Replace(w, []byte(`{"dirs":`), []byte(`{"also":"x","dirs":`), 1)
	if bytes.Equal(with, w) {
		t.Fatal("the edit did not apply")
	}
	return b64.Encode(with)
}

// TestReplay pins check 11: the second use of a key is a replay, while another key, the empty one
// included, is not on its first use; and a cache whose TTL is under twice the call window refuses every
// key, the window's double past int64 included.
func TestReplay(t *testing.T) {
	s := mesh(t)
	s.in.Chain = ptr(s.token(t))
	s.stamps = nil
	v := verify.New(s.cfg)
	for i, want := range []reason.Code{reason.OK, reason.Replay, reason.Replay} {
		if got, err := v.Verify(t.Context(), s.in); err != nil || got.Reason != want {
			t.Fatalf("use %d: Verify = %+v, %v, want %s", i+1, got, err, want)
		}
	}
	for _, key := range []string{"rid-1|orders|resp", ""} { // an empty key is a key, not an absent one
		s.in.NonceKey = ptr(key)
		for i, want := range []reason.Code{reason.OK, reason.Replay} {
			if got, err := v.Verify(t.Context(), s.in); err != nil || got.Reason != want {
				t.Fatalf("the key %q, use %d: Verify = %+v, %v, want %s", key, i+1, got, err, want)
			}
		}
	}

	const call, run = verify.CallMaxAgeMs, verify.RunMaxAgeMs
	tests := []struct {
		name           string
		ttl, call, run int64
		code           reason.Code
	}{
		{"a TTL of the run and call windows together", run + call, call, run, reason.OK},
		{"a TTL of the two windows and 1 ms", run + call + 1, call, run, reason.OK},
		{"a TTL 1 ms short", run + call - 1, call, run, reason.Replay},
		{"twice the call window, where the run window is the call window", 2 * call, call, call, reason.OK},
		{"twice the call window, where the run outlives the call", 2 * call, call, 30000, reason.Replay},
		{"a TTL of 0 for windows of 0", 0, 0, 0, reason.OK},
		{"a TTL of -1 for windows of 0", -1, 0, 0, reason.Replay},
		{"a TTL of -2^63 for windows of 0", math.MinInt64, 0, 0, reason.Replay},
		{"a TTL of 2^63 - 1 for windows whose sum is past it", math.MaxInt64, math.MaxInt64/2 + 1, math.MaxInt64/2 + 1, reason.Replay},
		{"a TTL of 2^63 - 1 for windows whose sum is it", math.MaxInt64, math.MaxInt64 / 2, math.MaxInt64/2 + 1, reason.OK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			for i := range s.stamps {
				s.stamps[i].TS = now
			}
			s.cfg.CallMaxAgeMs, s.cfg.RunMaxAgeMs = tt.call, tt.run
			s.cfg.Nonces = verify.NewMemoryNonceCache(tt.ttl)
			if got := s.run(t); got.Reason != tt.code {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// recorder is a NonceCache that records the keys it is offered.
type recorder struct {
	ttl     int64
	offered []string
	err     error
}

func (r *recorder) SeenBefore(_ context.Context, key string, now int64) (bool, error) {
	r.offered = append(r.offered, key)
	return false, r.err
}

func (r *recorder) TTL() int64 { return r.ttl }

// TestNonceSpending checks which results spend the nonce key: only those that reach check 11 with a key
// and a cache that remembers long enough. POLICY_EXPIRED spends none, nor does another peer, which check 10
// refuses first, and nor does a request whose proof is not the one its stamp signed for, which check 8b refuses
// before either: the cache is not asked at all.
func TestNonceSpending(t *testing.T) {
	tests := []struct {
		name  string
		make  func(*setup)
		spent bool
	}{
		{"OK", func(*setup) {}, true},
		{"policy expired", func(s *setup) { s.cfg.PolicyNotAfter = now - 1 }, false},
		{"blocks that do not read", func(s *setup) { s.in.Blocks = ptr("") }, false},
		{"a requirement not acted on", func(s *setup) { s.attach(s.t, stamp.EmptyBlock, block(s.t, nil, "x")) }, false},
		{"no nonce key", func(s *setup) { s.in.NonceKey = nil }, false},
		{"a cache that forgets too soon", func(s *setup) { s.cfg.Nonces.(*recorder).ttl = 2*verify.CallMaxAgeMs - 1 }, false},
		{"no proof, as its signer sent it", func(s *setup) { s.send(nil) }, true},
		{"the proof dropped on the way", func(s *setup) { s.in.Proof = nil }, false},
		{"the proof swapped for another route's", func(s *setup) { s.in.Proof = ptr(otherProof(s.t)) }, false},
		{"a proof beside a stamp that commits to none", func(s *setup) { s.committed = nil }, false},
		{"a proof that does not read, beside a stamp that commits", func(s *setup) {
			s.in.Proof = ptr(unreadableProof(s.t))
		}, false},
		{"the proof dropped on the way, sent by its signer's peer", func(s *setup) {
			s.in.Proof, s.in.Peer = nil, &verify.Peer{Svc: "orders"}
		}, false},
		{"another peer", func(s *setup) { s.in.Peer = &verify.Peer{Svc: "search"} }, false},
		{"its signer as the peer", func(s *setup) { s.in.Peer = &verify.Peer{Svc: "orders"} }, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			r := &recorder{ttl: verify.NonceTTLMs}
			s.cfg.Nonces = r
			tt.make(s)
			s.run(t)
			var want []string
			if tt.spent {
				want = []string{"rid-1|orders|req"}
			}
			if !slices.Equal(r.offered, want) {
				t.Fatalf("the cache was offered %q, want %q", r.offered, want)
			}
		})
	}
}

// TestNonceCacheFailure checks that a cache that can't answer makes Verify fail with its error, and a
// zero Result, which is not OK.
func TestNonceCacheFailure(t *testing.T) {
	s := mesh(t)
	down := errors.New("the store is down")
	s.cfg.Nonces = &recorder{ttl: verify.NonceTTLMs, err: down}
	s.in.Peer = &verify.Peer{Svc: "orders", Inst: "10.0.0.7"}
	s.in.Chain = ptr(s.token(t))
	got, err := verify.New(s.cfg).Verify(t.Context(), s.in)
	if !errors.Is(err, down) {
		t.Fatalf("Verify error = %v, want %v", err, down)
	}
	if got != (verify.Result{}) || got.OK() {
		t.Fatalf("Verify = %+v with the error, want the zero Result", got)
	}
}

// store is a NonceCache that, as one backed by a store would, answers with ctx's error once ctx is done.
type store struct{ recorder }

func (s *store) SeenBefore(ctx context.Context, key string, now int64) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.recorder.SeenBefore(ctx, key, now)
}

// TestCancelledContext checks that Verify hands its ctx to the nonce cache: a cache that honours a
// cancelled ctx makes Verify fail with its error and the zero Result, while a live ctx verifies.
func TestCancelledContext(t *testing.T) {
	s := mesh(t)
	s.cfg.Nonces = &store{recorder{ttl: verify.NonceTTLMs}}
	s.in.Chain = ptr(s.token(t))
	v := verify.New(s.cfg)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	got, err := v.Verify(ctx, s.in)
	if !errors.Is(err, context.Canceled) || got != (verify.Result{}) {
		t.Fatalf("Verify = %+v, %v under a cancelled ctx, want the zero Result and %v", got, err, context.Canceled)
	}
	if got, err := v.Verify(t.Context(), s.in); err != nil || !got.OK() {
		t.Fatalf("Verify = %+v, %v under a live ctx, want OK", got, err)
	}
}

// TestNewCopiesConfig checks that a verifier keeps its own copy of the Config's keyrings, roots and origins.
func TestNewCopiesConfig(t *testing.T) {
	for name, edit := range map[string]func(*verify.Config){
		"a key replaced":     func(c *verify.Config) { c.Keyrings[0].Keys["orders"] = pub(t, "pi") },
		"a key deleted":      func(c *verify.Config) { delete(c.Keyrings[0].Keys, "gateway") },
		"a keyring's window": func(c *verify.Config) { c.Keyrings[0].NotAfter = now - 1 },
		"a keyring replaced": func(c *verify.Config) { c.Keyrings[0] = verify.PinnedKeyring{} },
		"a root's bytes":     func(c *verify.Config) { c.Roots[0].Root[0] ^= 1 },
		"a root's rootId":    func(c *verify.Config) { c.Roots[0].RootID = "v0" },
		"a root's window":    func(c *verify.Config) { c.Roots[0].NotAfter = now - 1 },
		"a root replaced":    func(c *verify.Config) { c.Roots[0] = verify.PinnedRoot{} },
		"an origin":          func(c *verify.Config) { c.AllowedOrigins[0] = "orders" },
	} {
		t.Run(name, func(t *testing.T) {
			s := mesh(t)
			s.in.Chain = ptr(s.token(t))
			v := verify.New(s.cfg)
			edit(&s.cfg)
			if got, err := v.Verify(t.Context(), s.in); err != nil || !got.OK() {
				t.Fatalf("Verify = %+v, %v after the Config changed, want OK", got, err)
			}
		})
	}
}

// TestNewRefusesAnIncompleteConfig checks that New panics without a clock or a nonce cache, which no
// check can do without.
func TestNewRefusesAnIncompleteConfig(t *testing.T) {
	for name, edit := range map[string]func(*verify.Config){
		"no clock":       func(c *verify.Config) { c.Now = nil },
		"no nonce cache": func(c *verify.Config) { c.Nonces = nil },
	} {
		t.Run(name, func(t *testing.T) {
			cfg := mesh(t).cfg
			edit(&cfg)
			defer func() {
				if recover() == nil {
					t.Fatal("New did not panic")
				}
			}()
			verify.New(cfg)
		})
	}
}

// TestResult pins OK.
func TestResult(t *testing.T) {
	if !(verify.Result{Reason: reason.OK}).OK() {
		t.Fatal("an OK result is not OK")
	}
	for _, code := range []reason.Code{"", reason.PathNotAllowed, reason.PolicyExpired, "ok"} {
		if (verify.Result{Reason: code, SuspectSvc: "orders"}).OK() {
			t.Fatalf("a %q result is OK", code)
		}
	}
}

// TestWindows pins the spec's windows and NonceTTLFor.
func TestWindows(t *testing.T) {
	if verify.CallMaxAgeMs != 5000 || verify.RunMaxAgeMs != 1800000 || verify.NonceTTLMs != 1805000 {
		t.Fatal("the windows are not the spec's")
	}
	for _, tt := range []struct{ call, run, want int64 }{
		{verify.CallMaxAgeMs, verify.RunMaxAgeMs, verify.NonceTTLMs},
		{5000, 5000, 10000},
		{5000, 30000, 35000},
		{0, 0, 0},
		{10000, 10000, 20000},
		{math.MaxInt64 / 2, math.MaxInt64/2 + 1, math.MaxInt64},
		{math.MaxInt64/2 + 1, math.MaxInt64/2 + 1, math.MaxInt64},
		{math.MaxInt64, math.MaxInt64, math.MaxInt64},
		{math.MaxInt64, 0, math.MaxInt64},
		{0, math.MaxInt64, math.MaxInt64},
	} {
		if got := verify.NonceTTLFor(tt.call, tt.run); got != tt.want {
			t.Errorf("NonceTTLFor(%d, %d) = %d, want %d", tt.call, tt.run, got, tt.want)
		}
	}
}

// TestKeySpentForTheOriginsLife has the last signer stamp again each second under one origin, for the run
// window and past it, at a verifier whose cache is sized by NonceTTLFor: one call passes, whatever the run
// window, since the key is remembered for as long as the origin is accepted.
func TestKeySpentForTheOriginsLife(t *testing.T) {
	for _, run := range []int64{verify.CallMaxAgeMs, 30000, verify.RunMaxAgeMs} {
		s := mesh(t)
		clock := now
		s.cfg.Now = func() int64 { return clock }
		s.cfg.RunMaxAgeMs = run
		s.cfg.Nonces = verify.NewMemoryNonceCache(verify.NonceTTLFor(s.cfg.CallMaxAgeMs, run))
		s.stamps[0].TS = now
		v := verify.New(s.cfg)
		step, accepted := int64(1000), 0
		if run > 60000 {
			step = 7000
		}
		for clock = now - verify.CallMaxAgeMs; clock <= now+run+verify.CallMaxAgeMs; clock += step {
			s.stamps[1].TS = clock
			in := s.in
			in.Chain = ptr(s.token(t))
			r, err := v.Verify(t.Context(), in)
			if err != nil {
				t.Fatal(err)
			}
			if r.OK() {
				accepted++
			}
		}
		if accepted != 1 {
			t.Errorf("a run window of %d ms: %d calls passed under one origin, want 1", run, accepted)
		}
	}
}

// TestWhoAnUnprovenRouteNames pins the attribution of PATH_NOT_ALLOWED and PROOF_MISMATCH (verification.md,
// Receivers, the peer and attribution). A call reaches check 12 only with the proof, or the absence of one, that
// its last stamp committed to, so without a peer its unproven route names the last signer; a response's names
// no one, since its last signer signed for no proof; a proof that is not the one its stamp signed for names no
// one, since whoever carried the request could have dropped or altered it. With a peer each names the peer.
func TestWhoAnUnprovenRouteNames(t *testing.T) {
	last := [2]string{"orders", "ord-1"}
	none := [2]string{"", ""}
	for _, tt := range []struct {
		name    string
		make    func(*setup)
		code    reason.Code
		suspect [2]string // with no peer
	}{
		{"a call sent with no proof", func(s *setup) { s.send(nil) }, reason.PathNotAllowed, last},
		{"a call sent with another route's proof", func(s *setup) { s.send(ptr(otherProof(s.t))) }, reason.PathNotAllowed, last},
		{"a call whose proof was dropped on the way", func(s *setup) { s.in.Proof = nil }, reason.ProofMismatch, none},
		{"a call whose proof was swapped on the way", func(s *setup) { s.in.Proof = ptr(otherProof(s.t)) },
			reason.ProofMismatch, none},
		// The fixture's chain read as a response: the route leaves the receiver off, the gateway's stamp is the
		// one that commits, and the proof it committed to is for the longer route, so the route is not proven.
		{"a response on a route its proof does not prove", func(s *setup) { s.in.ReceiverInRoute = false },
			reason.PathNotAllowed, none},
		{"a response whose proof was dropped", func(s *setup) { s.in.ReceiverInRoute, s.in.Proof = false, nil },
			reason.ProofMismatch, none},
	} {
		s := mesh(t)
		tt.make(s)
		want := verify.Result{Reason: tt.code, SuspectSvc: tt.suspect[0], SuspectInst: tt.suspect[1]}
		if got := s.run(t); got != want {
			t.Errorf("%s, no peer: Verify = %+v, want %+v", tt.name, got, want)
		}
		s = mesh(t)
		tt.make(s)
		s.in.Peer = &verify.Peer{Svc: "orders", Inst: "10.0.0.5"}
		want = verify.Result{Reason: tt.code, SuspectSvc: "orders", SuspectInst: "10.0.0.5"}
		if got := s.run(t); got != want {
			t.Errorf("%s, a peer: Verify = %+v, want %+v", tt.name, got, want)
		}
	}
}

// TestADroppedProofSpendsNoKeyAndBlamesNoSigner: check 8b runs before the peer and the nonce, so a request whose
// proof was dropped on the way, whoever sends it, is PROOF_MISMATCH and spends nothing, and the request as its
// signer sent it, arriving after it, is OK and only then a replay.
func TestADroppedProofSpendsNoKeyAndBlamesNoSigner(t *testing.T) {
	s := mesh(t)
	v := verify.New(s.cfg)
	genuine := s.in
	genuine.Chain = ptr(s.token(t))
	dropped := genuine
	dropped.Proof = nil
	for _, tt := range []struct {
		name string
		in   verify.Input
		peer *verify.Peer
		want verify.Result
	}{
		{"the proof dropped, no peer", dropped, nil, verify.Result{Reason: reason.ProofMismatch}},
		// Before the peer check: another peer's copy with the proof dropped is the proof's fault, not the peer's.
		{"the proof dropped, sent by another peer", dropped, &verify.Peer{Svc: "search", Inst: "10.0.0.9"},
			verify.Result{Reason: reason.ProofMismatch, SuspectSvc: "search", SuspectInst: "10.0.0.9"}},
		{"the proof dropped, sent by its signer's peer", dropped, &verify.Peer{Svc: "orders", Inst: "10.0.0.7"},
			verify.Result{Reason: reason.ProofMismatch, SuspectSvc: "orders", SuspectInst: "10.0.0.7"}},
		{"the request as its signer sent it", genuine, &verify.Peer{Svc: "orders", Inst: "10.0.0.7"},
			verify.Result{Reason: reason.OK, SuspectSvc: "orders", SuspectInst: "10.0.0.7"}},
		{"the same request again", genuine, &verify.Peer{Svc: "orders", Inst: "10.0.0.7"},
			verify.Result{Reason: reason.Replay, SuspectSvc: "orders", SuspectInst: "10.0.0.7"}},
	} {
		in := tt.in
		in.Peer = tt.peer
		got, err := v.Verify(t.Context(), in)
		if err != nil {
			t.Fatalf("%s: %v", tt.name, err)
		}
		if got = bare(t, got); got != tt.want {
			t.Fatalf("%s: Verify = %+v, want %+v", tt.name, got, tt.want)
		}
	}
}

// signedPolicy returns a keyring of gateway's, orders' and pi's keys and the mesh root, each signed by
// the policy key of signer until its notAfter, and the pin of client-policy.
func signedPolicy(
	t *testing.T, signer string, keyringNotAfter, rootNotAfter int64,
) (policy.KeyringFile, policy.Root, string) {
	t.Helper()
	priv, _ := vectorkey.Vector(t, signer)
	policyPub := priv.Public().Text()
	services := map[string]string{}
	for _, svc := range []string{"gateway", "orders", "pi"} {
		services[svc] = pub(t, svc).Text()
	}
	kf, err := policy.SignKeyring(services, policyPub, keyringNotAfter, priv)
	if err != nil {
		t.Fatal(err)
	}
	s := mesh(t)
	root, err := policy.SignRoot(s.cfg.Roots[0].Root, s.cfg.Roots[0].RootID, rootNotAfter, priv)
	if err != nil {
		t.Fatal(err)
	}
	return kf, root, pub(t, "client-policy").Text()
}

// pinnedConfig is the Config a caller hands Pinned: everything but the pinned material, set by name, and
// material of its own that Pinned replaces.
func pinnedConfig(t *testing.T, s *setup) verify.Config {
	return verify.Config{
		Keyrings:       []verify.PinnedKeyring{{Keys: policy.Keyring{"other": pub(t, "orders")}, NotAfter: now}},
		Roots:          []verify.PinnedRoot{{Root: []byte("other"), RootID: "other", NotAfter: now}},
		PolicyNotAfter: -1,
		AllowedOrigins: []string{"gateway"},
		Sess:           "sess-2",
		Nonces:         s.cfg.Nonces,
		Now:            s.cfg.Now,
		CallMaxAgeMs:   pinnedCallMaxAgeMs,
		RunMaxAgeMs:    pinnedRunMaxAgeMs,
	}
}

// The windows pinnedConfig sets, neither the default, so that Pinned resetting them is seen.
const (
	pinnedCallMaxAgeMs = verify.CallMaxAgeMs + 1000
	pinnedRunMaxAgeMs  = verify.RunMaxAgeMs + 1000
)

// TestPinned checks that Pinned fills a Config that verifies from material the pin vouches for, each
// member keeping its own window, with the earlier of the windows as PolicyNotAfter, and keeps everything
// else the caller set.
func TestPinned(t *testing.T) {
	for _, w := range [][2]int64{{now + 10, now + 20}, {now + 20, now + 10}, {now, now}} {
		kf, root, pin := signedPolicy(t, "client-policy", w[0], w[1])
		s := mesh(t)
		for i := range s.stamps {
			s.stamps[i].Sess = "sess-2"
		}
		cfg, err := verify.Pinned([]policy.KeyringFile{kf}, []policy.Root{root}, pin, pinnedConfig(t, s))
		if err != nil {
			t.Fatalf("Pinned: %v", err)
		}
		if want := min(w[0], w[1]); cfg.PolicyNotAfter != want {
			t.Fatalf("PolicyNotAfter = %d, want %d", cfg.PolicyNotAfter, want)
		}
		if len(cfg.Keyrings) != 1 || len(cfg.Roots) != 1 {
			t.Fatalf("Pinned = %+v, want one keyring and one root", cfg)
		}
		k, r := cfg.Keyrings[0], cfg.Roots[0]
		if !bytes.Equal(r.Root, s.cfg.Roots[0].Root) || r.RootID != s.cfg.Roots[0].RootID || r.NotAfter != w[1] ||
			len(k.Keys) != 3 || k.Keys["orders"] != pub(t, "orders") || k.NotAfter != w[0] ||
			cfg.CallMaxAgeMs != pinnedCallMaxAgeMs || cfg.RunMaxAgeMs != pinnedRunMaxAgeMs || cfg.Sess != "sess-2" ||
			!slices.Equal(cfg.AllowedOrigins, []string{"gateway"}) {
			t.Fatalf("Pinned = %+v", cfg)
		}
		s.cfg = cfg
		s.cfg.Nonces = verify.NewMemoryNonceCache(verify.NonceTTLFor(pinnedCallMaxAgeMs, pinnedRunMaxAgeMs))
		if got := s.run(t); got != s.named(reason.OK) {
			t.Fatalf("Verify = %+v under the pinned Config", got)
		}
	}
}

// TestPinnedTakesTheEarlierOfTheLatestWindows checks that Pinned keeps several keyrings and roots in their
// order, each with its own window, and records as PolicyNotAfter the earlier of the latest keyring's
// notAfter and the latest root's: the last moment the pin vouches for some keyring and some root.
func TestPinnedTakesTheEarlierOfTheLatestWindows(t *testing.T) {
	tests := []struct {
		keyrings, roots []int64
		want            int64
	}{
		{[]int64{now + 10, now + 30}, []int64{now + 20, now + 5}, now + 20},
		{[]int64{now + 30, now + 10}, []int64{now + 5, now + 40}, now + 30},
		{[]int64{now + 10}, []int64{now + 5, now + 20, now}, now + 10},
		{[]int64{now, now}, []int64{now}, now},
	}
	for _, tt := range tests {
		var kfs []policy.KeyringFile
		var roots []policy.Root
		var pin string
		for _, w := range tt.keyrings {
			var kf policy.KeyringFile
			kf, _, pin = signedPolicy(t, "client-policy", w, now)
			kfs = append(kfs, kf)
		}
		for _, w := range tt.roots {
			_, root, _ := signedPolicy(t, "client-policy", now, w)
			roots = append(roots, root)
		}
		s := mesh(t)
		cfg, err := verify.Pinned(kfs, roots, pin, pinnedConfig(t, s))
		if err != nil {
			t.Fatalf("Pinned(%d, %d): %v", tt.keyrings, tt.roots, err)
		}
		if cfg.PolicyNotAfter != tt.want {
			t.Errorf("Pinned(%d, %d): PolicyNotAfter = %d, want %d", tt.keyrings, tt.roots, cfg.PolicyNotAfter,
				tt.want)
		}
		var gotKeyrings, gotRoots []int64
		for _, k := range cfg.Keyrings {
			gotKeyrings = append(gotKeyrings, k.NotAfter)
		}
		for _, r := range cfg.Roots {
			gotRoots = append(gotRoots, r.NotAfter)
		}
		if !slices.Equal(gotKeyrings, tt.keyrings) || !slices.Equal(gotRoots, tt.roots) {
			t.Errorf("Pinned(%d, %d) kept the windows %d and %d", tt.keyrings, tt.roots, gotKeyrings, gotRoots)
		}
	}
}

// TestPinnedRefuses checks that Pinned refuses material the pin does not vouch for now, naming the
// member by its place in its list, and refuses no keyring or no root.
func TestPinnedRefuses(t *testing.T) {
	type material struct {
		kfs   []policy.KeyringFile
		roots []policy.Root
		pin   string
	}
	good := func(t *testing.T) (policy.KeyringFile, policy.Root, string) {
		return signedPolicy(t, "client-policy", now, now)
	}
	one := func(kf policy.KeyringFile, root policy.Root, pin string) material {
		return material{[]policy.KeyringFile{kf}, []policy.Root{root}, pin}
	}
	tests := []struct {
		name  string
		make  func(t *testing.T) material
		names string
	}{
		{"a keyring under another policy key", func(t *testing.T) material {
			kf, _, pin := signedPolicy(t, "server-policy", now, now)
			_, root, _ := good(t)
			return one(kf, root, pin)
		}, "keyrings[0]"},
		{"a keyring with a bad signature", func(t *testing.T) material {
			kf, root, pin := good(t)
			kf.NotAfter++
			return one(kf, root, pin)
		}, "keyrings[0]"},
		{"an expired keyring", func(t *testing.T) material {
			kf, _, pin := signedPolicy(t, "client-policy", now-1, now)
			return one(kf, mustRoot(good(t)), pin)
		}, "keyrings[0]"},
		{"a pin that is not a key", func(t *testing.T) material {
			kf, root, _ := good(t)
			return one(kf, root, "AAAA")
		}, "keyrings[0]"},
		{"a second keyring under another policy key", func(t *testing.T) material {
			kf, root, pin := good(t)
			other, _, _ := signedPolicy(t, "server-policy", now, now)
			return material{[]policy.KeyringFile{kf, other}, []policy.Root{root}, pin}
		}, "keyrings[1]"},
		{"a second keyring expired", func(t *testing.T) material {
			kf, root, pin := good(t)
			expired, _, _ := signedPolicy(t, "client-policy", now-1, now)
			return material{[]policy.KeyringFile{kf, expired}, []policy.Root{root}, pin}
		}, "keyrings[1]"},
		{"a root under another policy key", func(t *testing.T) material {
			kf, _, pin := good(t)
			_, root, _ := signedPolicy(t, "server-policy", now, now)
			return one(kf, root, pin)
		}, "roots[0]"},
		{"an expired root", func(t *testing.T) material {
			kf, root, pin := signedPolicy(t, "client-policy", now, now-1)
			return one(kf, root, pin)
		}, "roots[0]"},
		{"a root that is not base64url", func(t *testing.T) material {
			kf, root, pin := good(t)
			priv, _ := vectorkey.Vector(t, "client-policy")
			root.Root = "not base64url"
			msg, err := policy.RootSigningBytes(root.RootID, root.Root, root.NotAfter, priv.Suite())
			if err != nil {
				t.Fatal(err)
			}
			root.Sig = vectorkey.RawSig(t, "client-policy", msg)
			return one(kf, root, pin)
		}, "roots[0]"},
		{"a second root under another policy key", func(t *testing.T) material {
			kf, root, pin := good(t)
			_, other, _ := signedPolicy(t, "server-policy", now, now)
			return material{[]policy.KeyringFile{kf}, []policy.Root{root, other}, pin}
		}, "roots[1]"},
		{"a second root expired", func(t *testing.T) material {
			kf, root, pin := good(t)
			_, expired, _ := signedPolicy(t, "client-policy", now, now-1)
			return material{[]policy.KeyringFile{kf}, []policy.Root{root, expired}, pin}
		}, "roots[1]"},
		{"no keyring", func(t *testing.T) material {
			_, root, pin := good(t)
			return material{nil, []policy.Root{root}, pin}
		}, "keyring"},
		{"an empty list of keyrings", func(t *testing.T) material {
			_, root, pin := good(t)
			return material{[]policy.KeyringFile{}, []policy.Root{root}, pin}
		}, "keyring"},
		{"no root", func(t *testing.T) material {
			kf, _, pin := good(t)
			return material{[]policy.KeyringFile{kf}, nil, pin}
		}, "root"},
		{"an empty list of roots", func(t *testing.T) material {
			kf, _, pin := good(t)
			return material{[]policy.KeyringFile{kf}, []policy.Root{}, pin}
		}, "root"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := tt.make(t)
			s := mesh(t)
			cfg, err := verify.Pinned(m.kfs, m.roots, m.pin, pinnedConfig(t, s))
			if err == nil || !strings.Contains(err.Error(), tt.names) {
				t.Fatalf("Pinned error = %v, want one naming %s", err, tt.names)
			}
			if cfg.Keyrings != nil || cfg.Roots != nil || cfg.Now != nil {
				t.Fatalf("Pinned = %+v with its error, want the zero Config", cfg)
			}
		})
	}
	t.Run("no clock or nonce cache", func(t *testing.T) {
		kf, root, pin := good(t)
		s := mesh(t)
		kfs, roots := []policy.KeyringFile{kf}, []policy.Root{root}
		if _, err := verify.Pinned(kfs, roots, pin, verify.Config{Nonces: s.cfg.Nonces}); err == nil {
			t.Fatal("Pinned took no clock")
		}
		if _, err := verify.Pinned(kfs, roots, pin, verify.Config{Now: s.cfg.Now}); err == nil {
			t.Fatal("Pinned took no nonce cache")
		}
	})
}

func mustRoot(_ policy.KeyringFile, root policy.Root, _ string) policy.Root { return root }

// firstOf breaks the checks makes do, all at once, and expects code, the first in the live order.
func firstOf(t *testing.T, code reason.Code, makes ...func(*setup)) {
	t.Helper()
	s := mesh(t)
	for _, m := range makes {
		m(s)
	}
	if got, want := s.run(t), s.named(code); got != want {
		t.Fatalf("Verify = %+v, want %+v", got, want)
	}
}

// faultNamed returns how the fault called name is made.
func faultNamed(t *testing.T, name string) func(*setup) {
	t.Helper()
	for _, f := range faults {
		if f.name == name {
			return f.make
		}
	}
	t.Fatalf("no fault named %q", name)
	return nil
}

// TestBlocksAbsentAndEveryExtEmptyIsOK: no blocks token is one empty block per stamp, which every ext "" matches;
// a service acting on example is handed one entry per stamp, none of which names it.
func TestBlocksAbsentAndEveryExtEmptyIsOK(t *testing.T) {
	s := mesh(t)
	s.cfg.Extensions = settings(t, "example")
	r := s.full(t)
	if bare(t, r) != s.named(reason.OK) {
		t.Fatalf("Verify = %+v, want OK", r)
	}
	got, ok := r.HandOver.Under("example")
	want := []verify.StampItems{{Svc: "gateway"}, {Svc: "orders"}}
	if !ok || !slices.EqualFunc(got, want, sameItems) {
		t.Fatalf("Under(example) = %+v, %t, want %+v", got, ok, want)
	}
}

// TestBlocksThatAreJSONNullAreExtensionMismatch: a token that reads as null is present, and is not an array of
// blocks, so it is never taken for no token.
func TestBlocksThatAreJSONNullAreExtensionMismatch(t *testing.T) {
	s := mesh(t)
	s.in.Blocks = ptr(b64.Encode([]byte("null")))
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestBlocksAbsentWhereAStampCommitsToABlockIsExtensionMismatch: a token stripped from a chain whose blocks were not
// all empty leaves a stamp whose ext is not "".
func TestBlocksAbsentWhereAStampCommitsToABlockIsExtensionMismatch(t *testing.T) {
	s := mesh(t)
	s.attach(t, stamp.EmptyBlock, example(t))
	if got := s.run(t); got != s.named(reason.OK) {
		t.Fatalf("with its blocks: Verify = %+v, want OK", got)
	}
	s.in.Blocks = nil
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("without them: Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestOneBlockTooFewIsExtensionMismatch: one block per stamp, not fewer.
func TestOneBlockTooFewIsExtensionMismatch(t *testing.T) {
	s := mesh(t)
	s.in.Blocks = blocksToken(t, stamp.EmptyBlock)
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestOneBlockTooManyIsExtensionMismatch: one block per stamp, not more, even an empty one.
func TestOneBlockTooManyIsExtensionMismatch(t *testing.T) {
	s := mesh(t)
	s.in.Blocks = blocksToken(t, stamp.EmptyBlock, stamp.EmptyBlock, stamp.EmptyBlock)
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestTwoBlocksSwappedIsExtensionMismatch: each block is matched to its own stamp, in chain order.
func TestTwoBlocksSwappedIsExtensionMismatch(t *testing.T) {
	s := mesh(t)
	s.attach(t, example(t), stamp.EmptyBlock)
	s.in.Blocks = blocksToken(t, stamp.EmptyBlock, example(t))
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestAnItemAlteredIsExtensionMismatch: a later hop cannot change a claim an earlier one made.
func TestAnItemAlteredIsExtensionMismatch(t *testing.T) {
	s := mesh(t)
	s.attach(t, example(t), stamp.EmptyBlock)
	s.in.Blocks = blocksToken(t, block(t, map[string][]string{"example": {`{"note":"n2"}`, "7"}}), stamp.EmptyBlock)
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestAnExtThatIsNotBase64urlIsExtensionMismatchNotChainMissing: ext is compared as text and never decoded, so a
// signed ext that is no base64url reads, and fails check 9a.
func TestAnExtThatIsNotBase64urlIsExtensionMismatchNotChainMissing(t *testing.T) {
	s := mesh(t)
	s.edit(1, func(st *stamp.Stamp) { st.Ext = "not base64url!" })
	s.in.Blocks = blocksToken(t, stamp.EmptyBlock, example(t))
	if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestAnExtThatIsTheHashOfTheEmptyBlockIsExtensionMismatch: the empty block's ext is "", not its hash, so a stamp
// signing the hash matches neither no token nor an array of empty blocks.
func TestAnExtThatIsTheHashOfTheEmptyBlockIsExtensionMismatch(t *testing.T) {
	sum := sha256.Sum256(stamp.EmptyBlock.Wire())
	for name, tok := range map[string]*string{
		"no token": nil, "an array of empty blocks": blocksToken(t, stamp.EmptyBlock, stamp.EmptyBlock),
	} {
		t.Run(name, func(t *testing.T) {
			s := mesh(t)
			s.edit(1, func(st *stamp.Stamp) { st.Ext = b64.Encode(sum[:]) })
			s.in.Blocks = tok
			if got := s.run(t); got != s.named(reason.ExtensionMismatch) {
				t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
			}
		})
	}
}

// TestANameOutsideTheAllowedListIsExtensionNotAllowed: with a list set, a name outside it is refused wherever a
// block holds it: in items, or only in the first block's requires.
func TestANameOutsideTheAllowedListIsExtensionNotAllowed(t *testing.T) {
	for name, bs := range map[string][]stamp.Block{
		"in items":                        {stamp.EmptyBlock, block(t, map[string][]string{"other": {`"o"`}})},
		"only in the first's requires":    {block(t, nil, "other"), stamp.EmptyBlock},
		"beside an allowed name in items": {block(t, map[string][]string{"example": {}, "other": {}}), stamp.EmptyBlock},
	} {
		t.Run(name, func(t *testing.T) {
			s := mesh(t)
			s.attach(t, bs...)
			s.cfg.Extensions = allowing(t, []string{"example"}, []string{"example"})
			if got := s.run(t); got != s.named(reason.ExtensionNotAllowed) {
				t.Fatalf("Verify = %+v, want EXTENSION_NOT_ALLOWED", got)
			}
		})
	}
}

// TestTheSameNameWithNoListIsOK: with no list the verifier carries any name, so the blocks above are OK, and a
// name the service does not act on is not handed over.
func TestTheSameNameWithNoListIsOK(t *testing.T) {
	s := mesh(t)
	s.attach(t, stamp.EmptyBlock, block(t, map[string][]string{"other": {`"o"`}}))
	s.cfg.Extensions = settings(t, "example")
	r := s.full(t)
	if bare(t, r) != s.named(reason.OK) {
		t.Fatalf("Verify = %+v, want OK", r)
	}
	if _, ok := r.HandOver.Under("other"); ok || !slices.Equal(r.HandOver.Names(), []string{"example"}) {
		t.Fatalf("the hand-over holds %q", r.HandOver.Names())
	}
}

// TestTheCallersRequiresOfAnExtensionNotActedOnIsExtensionRequired: the last block's requires binds the receiver.
func TestTheCallersRequiresOfAnExtensionNotActedOnIsExtensionRequired(t *testing.T) {
	s := mesh(t)
	s.attach(t, stamp.EmptyBlock, block(t, nil, "example"))
	if got := s.run(t); got != s.named(reason.ExtensionRequired) {
		t.Fatalf("Verify = %+v, want EXTENSION_REQUIRED", got)
	}
	s.cfg.Extensions = settings(t, "example")
	if got := s.run(t); got != s.named(reason.OK) {
		t.Fatalf("acting on it: Verify = %+v, want OK", got)
	}
}

// TestAnEarlierBlocksRequiresBindsNoOne: only the direct caller's requires binds.
func TestAnEarlierBlocksRequiresBindsNoOne(t *testing.T) {
	s := mesh(t)
	s.attach(t, block(t, nil, "example"), stamp.EmptyBlock)
	if got := s.run(t); got != s.named(reason.OK) {
		t.Fatalf("Verify = %+v, want OK", got)
	}
}

// TestTwoRequiredNamesOneActedOnIsExtensionRequired: every name the last block requires must be acted on, not one
// of them.
func TestTwoRequiredNamesOneActedOnIsExtensionRequired(t *testing.T) {
	for _, acts := range [][]string{{"example"}, {"other"}} {
		s := mesh(t)
		s.attach(t, stamp.EmptyBlock, block(t, nil, "example", "other"))
		s.cfg.Extensions = settings(t, acts...)
		if got := s.run(t); got != s.named(reason.ExtensionRequired) {
			t.Fatalf("acting on %q: Verify = %+v, want EXTENSION_REQUIRED", acts, got)
		}
	}
	s := mesh(t)
	s.attach(t, stamp.EmptyBlock, block(t, nil, "example", "other"))
	s.cfg.Extensions = settings(t, "example", "other")
	if got := s.run(t); got != s.named(reason.OK) {
		t.Fatalf("acting on both: Verify = %+v, want OK", got)
	}
}

// sameItems compares two hand-over entries by value.
func sameItems(a, b verify.StampItems) bool {
	return a.Svc == b.Svc && a.Named == b.Named && slices.Equal(a.Items, b.Items)
}

// TestOnOKTheHandOverHoldsOneEntryPerStampForEachNameActedOn: for each name acted on, one entry per stamp in chain
// order, with its signer, whether its block names it, and its items as their JCS text; a name a block only
// requires is not named; a name not acted on is not handed over.
func TestOnOKTheHandOverHoldsOneEntryPerStampForEachNameActedOn(t *testing.T) {
	s := mesh(t)
	s.attach(t, block(t, map[string][]string{"example": {}}, "influence"),
		block(t, map[string][]string{"example": {`{"note":"n1"}`, "7"}, "other": {"1"}}))
	s.cfg.Extensions = settings(t, "example", "influence")
	r := s.full(t)
	if bare(t, r) != s.named(reason.OK) {
		t.Fatalf("Verify = %+v, want OK", r)
	}
	h := r.HandOver
	if !h.Verified() || !slices.Equal(h.Names(), []string{"example", "influence"}) {
		t.Fatalf("the hand-over is verified %t and holds %q", h.Verified(), h.Names())
	}
	for name, want := range map[string][]verify.StampItems{
		"example": {{Svc: "gateway", Named: true, Items: []string{}},
			{Svc: "orders", Named: true, Items: []string{`{"note":"n1"}`, "7"}}},
		"influence": {{Svc: "gateway"}, {Svc: "orders"}},
	} {
		got, ok := h.Under(name)
		if !ok || !slices.EqualFunc(got, want, sameItems) {
			t.Errorf("Under(%s) = %+v, %t, want %+v", name, got, ok, want)
		}
	}
	if _, ok := h.Under("other"); ok {
		t.Error("the hand-over holds other, which the service does not act on")
	}
}

// TestARefusalHandsNothingOver: no result of the live order but OK carries a hand-over.
func TestARefusalHandsNothingOver(t *testing.T) {
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			s := mesh(t)
			s.cfg.Extensions = settings(t, "influence") // not example, which a fault requires
			f.make(s)
			if r := s.full(t); r.OK() || r.HandOver != nil {
				t.Fatalf("Verify = %+v, hand-over %v", r, r.HandOver)
			}
		})
	}
}

// TestAWrongPeerIsFoundBeforeTheNonceIsSpent: a captured request sent by another peer is PEER_MISMATCH and spends
// nothing, so its signer's own sending, with the same nonce key, is then OK, not REPLAY.
func TestAWrongPeerIsFoundBeforeTheNonceIsSpent(t *testing.T) {
	s := mesh(t)
	in := s.in
	in.Chain = ptr(s.token(t))
	v := verify.New(s.cfg)
	for _, tt := range []struct {
		peer verify.Peer
		code reason.Code
	}{
		{verify.Peer{Svc: "search", Inst: "10.0.0.9"}, reason.PeerMismatch},
		{verify.Peer{Svc: "orders", Inst: "10.0.0.7"}, reason.OK},
		{verify.Peer{Svc: "orders", Inst: "10.0.0.7"}, reason.Replay},
	} {
		in.Peer = &tt.peer
		got, err := v.Verify(t.Context(), in)
		if err != nil || got.Reason != tt.code || got.SuspectSvc != tt.peer.Svc {
			t.Fatalf("sent by %s: Verify = %+v, %v, want %s naming the peer", tt.peer.Svc, got, err, tt.code)
		}
	}
}

// TestAWrongPeerIsFoundBeforeAnUnprovenRoute: check 10 before check 12.
func TestAWrongPeerIsFoundBeforeAnUnprovenRoute(t *testing.T) {
	firstOf(t, reason.PeerMismatch, faultNamed(t, "no proof, and none committed to"), faultNamed(t, "another peer"))
}

// TestAReplayIsFoundBeforeAnUnprovenRoute: check 11 spends the key before check 12, so a request on no proven route
// sent twice is PATH_NOT_ALLOWED, then REPLAY.
func TestAReplayIsFoundBeforeAnUnprovenRoute(t *testing.T) {
	s := mesh(t)
	s.send(nil)
	in := s.in
	in.Chain = ptr(s.token(t))
	v := verify.New(s.cfg)
	for _, want := range []reason.Code{reason.PathNotAllowed, reason.Replay} {
		if got, err := v.Verify(t.Context(), in); err != nil || got.Reason != want {
			t.Fatalf("Verify = %+v, %v, want %s", got, err, want)
		}
	}
}

// TestABadBlockIsFoundBeforeAWrongPeer: check 9a before check 10.
func TestABadBlockIsFoundBeforeAWrongPeer(t *testing.T) {
	firstOf(t, reason.ExtensionMismatch, faultNamed(t, "another peer"),
		faultNamed(t, "a block the stamp does not commit to"))
}

// TestADisallowedOriginIsFoundBeforeABadSignature: check 2 before check 3.
func TestADisallowedOriginIsFoundBeforeABadSignature(t *testing.T) {
	firstOf(t, reason.BadOrigin, faultNamed(t, "a bad signature"), faultNamed(t, "an origin not allowed"))
}

// TestAWrongReceiverIsFoundBeforeAnotherRID: check 4 before check 5.
func TestAWrongReceiverIsFoundBeforeAnotherRID(t *testing.T) {
	firstOf(t, reason.BindingMismatch, faultNamed(t, "another rid"), faultNamed(t, "a chain for another receiver"))
}

// TestAnotherRIDIsFoundBeforeAnotherSession: check 5 before check 6.
func TestAnotherRIDIsFoundBeforeAnotherSession(t *testing.T) {
	firstOf(t, reason.RIDMismatch, faultNamed(t, "another session"), faultNamed(t, "another rid"))
}

// TestAnotherSessionIsFoundBeforeAStaleStamp: check 6 before check 7.
func TestAnotherSessionIsFoundBeforeAStaleStamp(t *testing.T) {
	firstOf(t, reason.SessionUnknown, faultNamed(t, "a stale call"), faultNamed(t, "another session"))
}

// TestAStaleStampIsFoundBeforeAWrongBinding: check 7 before check 8.
func TestAStaleStampIsFoundBeforeAWrongBinding(t *testing.T) {
	firstOf(t, reason.Expired, faultNamed(t, "another binding"), faultNamed(t, "a stale call"))
}

// TestVerifierExtensionsAreTheConfigs: a transport reads the settings back from the verifier, so a service cannot
// verify under one actsOn and build its blocks under another.
func TestVerifierExtensionsAreTheConfigs(t *testing.T) {
	cfg := mesh(t).cfg
	if got := verify.New(cfg).Extensions(); len(got.ActsOn()) != 0 || !got.Carries("anything") {
		t.Fatalf("the zero settings come back acting on %q", got.ActsOn())
	}
	cfg.Extensions = allowing(t, []string{"example"}, []string{"example", "other"})
	got := verify.New(cfg).Extensions()
	allowed, listed := got.Allowed()
	if !slices.Equal(got.ActsOn(), []string{"example"}) || !listed ||
		!slices.Equal(allowed, []string{"example", "other"}) {
		t.Fatalf("Extensions = acts on %q, allows %q (%t)", got.ActsOn(), allowed, listed)
	}
}
