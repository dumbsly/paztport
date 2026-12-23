// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package chaincheck_test

import (
	"crypto/sha256"
	"math"
	"slices"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/chaincheck"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
)

// chain signs a chain from gateway to orders, for payment, with rid as every stamp's rid.
func chain(t *testing.T, rid string) (stamp.Chain, policy.Keyring) {
	t.Helper()
	keyring := policy.Keyring{}
	c := stamp.Chain{
		{Svc: "gateway", Inst: "gw-1", RID: rid, TS: 1, Rcv: "orders", Bind: "bind-0"},
		{Svc: "orders", Inst: "ord-1", RID: rid, TS: 2, Rcv: "payment", Bind: "bind-1"},
	}
	for i, s := range c {
		if i > 0 {
			prev, err := stamp.PrevOf(c[i-1].Sig)
			if err != nil {
				t.Fatal(err)
			}
			s.Prev = prev
		}
		priv, pub := vectorkey.Vector(t, s.Svc)
		keyring[s.Svc] = pub
		signed, err := stamp.Sign(s, priv)
		if err != nil {
			t.Fatal(err)
		}
		c[i] = signed
	}
	return c, keyring
}

// TestStampsRID checks check 5's rid: the origin's when none is given, and otherwise the one given, ""
// included, which is a rid like any other and not a request for the origin's.
func TestStampsRID(t *testing.T) {
	ptr := func(s string) *string { return &s }
	tests := []struct {
		name  string
		chain string
		rid   *string
		code  reason.Code
	}{
		{"the origin's", "rid-1", nil, reason.OK},
		{"the one given", "rid-1", ptr("rid-1"), reason.OK},
		{"another one given", "rid-1", ptr("rid-2"), reason.RIDMismatch},
		{"an empty one given", "rid-1", ptr(""), reason.RIDMismatch},
		{"an empty one, given and carried", "", ptr(""), reason.OK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, keyring := chain(t, tt.chain)
			got := chaincheck.Stamps(c, []policy.Keyring{keyring}, []string{"gateway"}, "", "payment", tt.rid)
			if got != tt.code {
				t.Fatalf("Stamps = %s, want %s", got, tt.code)
			}
		})
	}
}

// TestStampsEmptyChain checks that an empty chain, which no reader returns, is CHAIN_MISSING and not a
// panic.
func TestStampsEmptyChain(t *testing.T) {
	if got := chaincheck.Stamps(nil, nil, nil, "", "payment", nil); got != reason.ChainMissing {
		t.Fatalf("Stamps = %s, want CHAIN_MISSING", got)
	}
	if got := chaincheck.Route(nil, true, nil, nil); got != reason.PathNotAllowed {
		t.Fatalf("Route = %s, want PATH_NOT_ALLOWED", got)
	}
	tok := "W10" // the token of []
	for _, in := range []*string{nil, &tok} {
		if bs, got := chaincheck.Match(nil, in); got != reason.OK || len(bs) != 0 {
			t.Fatalf("Match = %v, %s, want no blocks and OK", bs, got)
		}
		if bs, got := chaincheck.Blocks(nil, in, carryAll, actsOn("example"), true); got != reason.OK || len(bs) != 0 {
			t.Fatalf("Blocks = %v, %s, want no blocks and OK", bs, got)
		}
	}
}

// TestBinding pins check 8: the last stamp's bind is the one expected, "" included, and none expected matches
// nothing.
func TestBinding(t *testing.T) {
	ptr := func(s string) *string { return &s }
	for _, tt := range []struct {
		bind     string
		expected *string
		code     reason.Code
	}{
		{"bind-1", ptr("bind-1"), reason.OK},
		{"", ptr(""), reason.OK},
		{"bind-1", ptr("bind-2"), reason.BindingMismatch},
		{"", nil, reason.BindingMismatch},
		{"bind-1", nil, reason.BindingMismatch},
	} {
		if got := chaincheck.Binding(stamp.Stamp{Bind: tt.bind}, tt.expected); got != tt.code {
			t.Errorf("Binding(%q, %v) = %s, want %s", tt.bind, tt.expected, got, tt.code)
		}
	}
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

// token returns the token of bs.
func token(t *testing.T, bs ...stamp.Block) *string {
	t.Helper()
	tok, err := stamp.Blocks(bs).Token()
	if err != nil {
		t.Fatal(err)
	}
	return &tok
}

// committed returns a two-stamp chain whose stamps commit to bs, one ext per stamp. Check 9a reads ext as text,
// so the stamps need no signature.
func committed(bs ...stamp.Block) stamp.Chain {
	c := stamp.Chain{{Svc: "gateway", Rcv: "orders"}, {Svc: "orders", Rcv: "payment"}}
	for i, b := range bs {
		c[i].Ext = b.Commit()
	}
	return c
}

// carryAll carries every name, as settings with no list do.
func carryAll(string) bool { return true }

// actsOn returns the predicate of settings acting on names.
func actsOn(names ...string) func(string) bool {
	return func(n string) bool { return slices.Contains(names, n) }
}

// TestMatch pins check 9a alone: one block per stamp, each committing to its stamp's ext, compared as text; an
// absent token is one empty block per stamp, while a token that reads as anything but an array of blocks, null
// and "" among them, is EXTENSION_MISMATCH. The blocks come back on OK only.
func TestMatch(t *testing.T) {
	ex := block(t, map[string][]string{"example": {`{"note":"n1"}`, "7"}}, "example")
	empty := stamp.EmptyBlock
	null, blank, object := "bnVsbA", "", "e30" // the tokens of null, of no bytes, and of {}
	notB64 := committed(empty, ex)
	notB64[1].Ext = "not base64url!"
	hashOfEmpty := committed(empty, empty)
	hashOfEmpty[1].Ext = "VoOAqZrz-hqbulk2GETeNxx5p43bDqFNbKY-EGzv1cM" // b64url(SHA-256({"items":{},"requires":[]}))
	for _, tt := range []struct {
		name  string
		chain stamp.Chain
		tok   *string
		code  reason.Code
	}{
		{"no token, every ext empty", committed(empty, empty), nil, reason.OK},
		{"an array of empty blocks", committed(empty, empty), token(t, empty, empty), reason.OK},
		{"blocks matching", committed(empty, ex), token(t, empty, ex), reason.OK},
		{"no token where a stamp commits to a block", committed(empty, ex), nil, reason.ExtensionMismatch},
		{"a token of null", committed(empty, empty), &null, reason.ExtensionMismatch},
		{"an empty token", committed(empty, empty), &blank, reason.ExtensionMismatch},
		{"a token of an object", committed(empty, empty), &object, reason.ExtensionMismatch},
		{"one block too few", committed(empty, empty), token(t, empty), reason.ExtensionMismatch},
		{"one block too many", committed(empty, empty), token(t, empty, empty, empty), reason.ExtensionMismatch},
		{"two blocks swapped", committed(ex, empty), token(t, empty, ex), reason.ExtensionMismatch},
		{"an item altered", committed(empty, ex),
			token(t, empty, block(t, map[string][]string{"example": {`{"note":"n2"}`, "7"}}, "example")),
			reason.ExtensionMismatch},
		{"an ext that is not base64url", notB64, token(t, empty, ex), reason.ExtensionMismatch},
		{"an ext that is the hash of the empty block", hashOfEmpty, token(t, empty, empty), reason.ExtensionMismatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bs, got := chaincheck.Match(tt.chain, tt.tok)
			if got != tt.code {
				t.Fatalf("Match = %s, want %s", got, tt.code)
			}
			if got != reason.OK {
				if bs != nil {
					t.Fatalf("Match refused with blocks %v", bs)
				}
				return
			}
			if len(bs) != len(tt.chain) {
				t.Fatalf("Match gave %d blocks for %d stamps", len(bs), len(tt.chain))
			}
			for i, b := range bs {
				if b.Commit() != tt.chain[i].Ext {
					t.Errorf("block %d commits to %q, its stamp to %q", i, b.Commit(), tt.chain[i].Ext)
				}
			}
		})
	}
	if sum := sha256.Sum256(stamp.EmptyBlock.Wire()); hashOfEmpty[1].Ext != b64.Encode(sum[:]) {
		t.Fatal("the test's hash of the empty block is not its hash")
	}
}

// TestBlocks pins checks 9b and 9c after 9a: a name in any block's items or requires outside the carried names is
// EXTENSION_NOT_ALLOWED, and live, a name the last block requires that the service does not act on is
// EXTENSION_REQUIRED; an earlier block's requires binds no one, and offline 9c does not run. 9a comes first.
func TestBlocks(t *testing.T) {
	empty := stamp.EmptyBlock
	names := block(t, map[string][]string{"other": {}})
	requiresOther := block(t, nil, "other")
	requiresTwo := block(t, nil, "example", "other")
	carryExample := actsOn("example")
	for _, tt := range []struct {
		name    string
		blocks  []stamp.Block
		carries func(string) bool
		actsOn  func(string) bool
		live    bool
		code    reason.Code
	}{
		{"a name in items not carried", []stamp.Block{empty, names}, carryExample, carryExample, true,
			reason.ExtensionNotAllowed},
		{"a name only in the first block's requires not carried", []stamp.Block{requiresOther, empty}, carryExample,
			carryAll, true, reason.ExtensionNotAllowed},
		{"the same, offline", []stamp.Block{requiresOther, empty}, carryExample, carryAll, false,
			reason.ExtensionNotAllowed},
		{"a name in items, every name carried", []stamp.Block{empty, names}, carryAll, actsOn(), true, reason.OK},
		{"the last block requires what is not acted on", []stamp.Block{empty, requiresOther}, carryAll,
			carryExample, true, reason.ExtensionRequired},
		{"the same, offline", []stamp.Block{empty, requiresOther}, carryAll, carryExample, false, reason.OK},
		{"an earlier block requires what is not acted on", []stamp.Block{requiresOther, empty}, carryAll,
			carryExample, true, reason.OK},
		{"two required, one acted on", []stamp.Block{empty, requiresTwo}, carryAll, carryExample, true,
			reason.ExtensionRequired},
		{"two required, both acted on", []stamp.Block{empty, requiresTwo}, carryAll, actsOn("example", "other"), true,
			reason.OK},
		{"not carried and not acted on: 9b first", []stamp.Block{empty, requiresOther}, carryExample, carryExample,
			true, reason.ExtensionNotAllowed},
	} {
		t.Run(tt.name, func(t *testing.T) {
			c := committed(tt.blocks...)
			bs, got := chaincheck.Blocks(c, token(t, tt.blocks...), tt.carries, tt.actsOn, tt.live)
			if got != tt.code {
				t.Fatalf("Blocks = %s, want %s", got, tt.code)
			}
			if (bs != nil) != (got == reason.OK) {
				t.Fatalf("Blocks gave %v with %s", bs, got)
			}
		})
	}
	// 9a before 9b and 9c: a block that is not its stamp's is refused before any name in it is read.
	c := committed(empty, empty)
	if _, got := chaincheck.Blocks(c, token(t, empty, requiresOther), carryExample, carryExample, true); got !=
		reason.ExtensionMismatch {
		t.Fatalf("Blocks = %s, want EXTENSION_MISMATCH", got)
	}
}

// TestCurrent pins when a member is current: its window is math.MaxInt64, for none, or a protocol integer,
// and the time is at most it. Any other window is current at no time.
func TestCurrent(t *testing.T) {
	tests := []struct {
		notAfter, at int64
		want         bool
	}{
		{100, 100, true},
		{100, 99, true},
		{100, 101, false},
		{0, 0, true},
		{0, math.MinInt64, true},
		{json.MaxSafe, json.MaxSafe, true},
		{json.MaxSafe, json.MaxSafe + 1, false},
		{math.MaxInt64, math.MaxInt64, true},
		{math.MaxInt64, math.MinInt64, true},
		{json.MaxSafe + 1, 0, false},
		{math.MaxInt64 - 1, 0, false},
		{-1, -2, false},
		{-1, math.MinInt64, false},
		{math.MinInt64, math.MinInt64, false},
	}
	for _, tt := range tests {
		if got := chaincheck.Current(tt.notAfter, tt.at); got != tt.want {
			t.Errorf("Current(%d, %d) = %t, want %t", tt.notAfter, tt.at, got, tt.want)
		}
	}
}

// TestKeysFor checks that the keys keyrings give a service are looked up by its own name in each, in their
// order, each distinct key once however many keyrings hold it, and that none is none. Keys are told apart by
// their text: the same bytes under another suite are another key, and a key the SDK cannot use is kept.
func TestKeysFor(t *testing.T) {
	_, a := vectorkey.Vector(t, "gateway")
	_, b := vectorkey.Vector(t, "orders")
	again, err := keys.ParsePublic(a.Text())
	if err != nil {
		t.Fatal(err)
	}
	relabelled, err := keys.ParsePublic(vectorkey.Relabel(t, a.Text(), "mldsa44"))
	if err != nil {
		t.Fatal(err)
	}
	keyrings := []policy.Keyring{
		{"orders": a},
		nil,
		{"orders": again, "Orders": b},
		{"orders": b, "gateway": a},
		{"orders-1": b},
		{"orders": relabelled},
		{"orders": relabelled},
	}
	got := chaincheck.KeysFor(keyrings, "orders")
	if !slices.Equal(got, []keys.Public{a, b, relabelled}) {
		t.Fatalf("KeysFor = %v, want the two keys then the relabelled one, each once", got)
	}
	if got[2].Usable() {
		t.Fatal("the relabelled key is usable")
	}
	for _, svc := range []string{"payment", "", "Orders "} {
		if got := chaincheck.KeysFor(keyrings[:2], svc); len(got) != 0 {
			t.Errorf("KeysFor(%q) = %v, want none", svc, got)
		}
	}
	if got := chaincheck.KeysFor(nil, "orders"); len(got) != 0 {
		t.Errorf("KeysFor of no keyring = %v, want none", got)
	}
}

// TestAKeyThatCannotBeUsedVerifiesNothing holds check 3 to the suites rule: a service whose only keys cannot be
// used is BAD_SIGNATURE, as under a wrong key; such a key for one service leaves every other service verifying;
// and a service with one unusable and one good key verifies under the good one.
func TestAKeyThatCannotBeUsedVerifiesNothing(t *testing.T) {
	c, keyring := chain(t, "rid-1")
	stamps := func(keyrings ...policy.Keyring) reason.Code {
		return chaincheck.Stamps(c, keyrings, []string{"gateway"}, "", "payment", nil)
	}
	if got := stamps(keyring); got != reason.OK {
		t.Fatalf("the chain the cases edit is %s", got)
	}
	orders := keyring["orders"].Text()
	for name, text := range map[string]string{
		"orders' bytes under a suite no SDK builds": vectorkey.Relabel(t, orders, "mldsa44"),
		"ed25519 bytes that are not a key":          orders[:len(orders)-2] + "g",
	} {
		unusable, err := keys.ParsePublic(text)
		if err != nil || unusable.Usable() {
			t.Fatalf("%s: the key reads %v and is usable %v", name, err, unusable.Usable())
		}
		only := policy.Keyring{"gateway": keyring["gateway"], "orders": unusable}
		if got := stamps(only); got != reason.BadSignature {
			t.Errorf("%s as orders' only key: Stamps = %s, want BAD_SIGNATURE", name, got)
		}
		// Unusable keys for other services change nothing for this chain's signers.
		others := policy.Keyring{"gateway": keyring["gateway"], "orders": keyring["orders"], "payment": unusable,
			"search": unusable}
		if got := stamps(others); got != reason.OK {
			t.Errorf("%s as other services' key: Stamps = %s, want OK", name, got)
		}
		// One unusable and one good key across two keyrings, in either order.
		if got := stamps(only, keyring); got != reason.OK {
			t.Errorf("%s then the good key: Stamps = %s, want OK", name, got)
		}
		if got := stamps(keyring, only); got != reason.OK {
			t.Errorf("the good key then %s: Stamps = %s, want OK", name, got)
		}
	}
	// A service in no keyring is BAD_SIGNATURE too: the verifier has no code for an unknown key.
	if got := stamps(policy.Keyring{"gateway": keyring["gateway"]}); got != reason.BadSignature {
		t.Errorf("Stamps with no key for orders = %s, want BAD_SIGNATURE", got)
	}
}

// TestTheLinkIsTheHashOfTheSigBefore holds check 3's link to stamp.PrevOf: the chain is signed whole each time,
// so each case fails for its prev alone.
func TestTheLinkIsTheHashOfTheSigBefore(t *testing.T) {
	gatewayKey, gatewayPub := vectorkey.Vector(t, "gateway")
	ordersKey, ordersPub := vectorkey.Vector(t, "orders")
	keyring := policy.Keyring{"gateway": gatewayPub, "orders": ordersPub}
	origin, err := stamp.Sign(stamp.Stamp{Svc: "gateway", Inst: "gw-1", RID: "r", TS: 1, Rcv: "orders", Bind: "b0"},
		gatewayKey)
	if err != nil {
		t.Fatal(err)
	}
	link, err := stamp.PrevOf(origin.Sig)
	if err != nil {
		t.Fatal(err)
	}
	sigBytes, err := b64.Decode(origin.Sig)
	if err != nil {
		t.Fatal(err)
	}
	bare := sha256.Sum256(sigBytes)
	for _, tt := range []struct {
		name, prev string
		want       reason.Code
	}{
		{"the hash of the sig before, under its prefix", link, reason.OK},
		{"the sig before in full, as an earlier wire version linked", origin.Sig, reason.BrokenLink},
		{"the hash of the sig before with no prefix", b64.Encode(bare[:]), reason.BrokenLink},
		{"nothing", "", reason.BrokenLink},
		{"the link with a character changed", "A" + link[1:], reason.BrokenLink},
	} {
		next, err := stamp.Sign(stamp.Stamp{Svc: "orders", Inst: "o-1", RID: "r", TS: 2, Rcv: "payment", Bind: "b1",
			Prev: tt.prev}, ordersKey)
		if err != nil {
			t.Fatal(err)
		}
		got := chaincheck.Stamps(stamp.Chain{origin, next}, []policy.Keyring{keyring}, []string{"gateway"}, "", "payment", nil)
		if got != tt.want {
			t.Errorf("prev %s: Stamps = %s, want %s", tt.name, got, tt.want)
		}
	}
	// An origin whose prev is not "" is a broken link too, signed as it is.
	odd, err := stamp.Sign(stamp.Stamp{Svc: "gateway", Inst: "gw-1", RID: "r", TS: 1, Rcv: "payment", Bind: "b0",
		Prev: link}, gatewayKey)
	if err != nil {
		t.Fatal(err)
	}
	if got := chaincheck.Stamps(stamp.Chain{odd}, []policy.Keyring{keyring}, []string{"gateway"}, "", "payment", nil); got != reason.BrokenLink {
		t.Errorf("an origin with a prev: Stamps = %s, want BROKEN_LINK", got)
	}
}

// proofToken returns the token of a proof that reads, labelled by rootID, and its commitment.
func proofToken(t *testing.T, rootID string) (tok, commitment string) {
	t.Helper()
	p := policy.Proof{LeafSalt: b64.Encode(make([]byte, 16)), Siblings: []string{b64.Encode(make([]byte, 32))},
		Dirs: "L", RootID: rootID}
	tok, err := p.Token()
	if err != nil {
		t.Fatal(err)
	}
	commitment, err = policy.CommitProof(&p)
	if err != nil {
		t.Fatal(err)
	}
	return tok, commitment
}

// TestProof pins check 8b on chains of one, two and three stamps. The check reads only each stamp's proof, so
// the stamps are unsigned, and each case differs from one that passes in the one thing its name says.
func TestProof(t *testing.T) {
	tok, c := proofToken(t, "r1")
	otherTok, otherC := proofToken(t, "r2")
	if c == otherC || c == "" {
		t.Fatal("the two proofs share a commitment, or one has none")
	}
	// A token that is base64url of JSON and fails step 1: dirs one short.
	p, _ := policy.ReadProof(tok)
	w, _ := p.Wire()
	unreadable := b64.Encode([]byte(strings.Replace(string(w), `"dirs":"L"`, `"dirs":""`, 1)))
	if _, err := policy.ReadProof(unreadable); err == nil {
		t.Fatal("the unreadable token reads")
	}
	sum := sha256.Sum256(mustDecode(t, unreadable))
	ofUnreadable := b64.Encode(sum[:])
	notBase64 := "*"
	chainOf := func(proofs ...string) stamp.Chain {
		out := make(stamp.Chain, len(proofs))
		for i, proof := range proofs {
			out[i] = stamp.Stamp{Svc: "s", Proof: proof}
		}
		return out
	}
	for _, tt := range []struct {
		name    string
		chain   stamp.Chain
		inRoute bool
		tok     *string
		want    reason.Code
	}{
		// A call: the last stamp commits.
		{"a call, the proof its last stamp commits to", chainOf("", c), true, &tok, reason.OK},
		{"a call, no proof and none committed to", chainOf("", ""), true, nil, reason.OK},
		{"a call, the proof dropped", chainOf("", c), true, nil, reason.ProofMismatch},
		{"a call, another route's proof", chainOf("", c), true, &otherTok, reason.ProofMismatch},
		{"a call, a proof beside a stamp that holds none", chainOf("", ""), true, &tok, reason.ProofMismatch},
		{"a call, only the first stamp commits", chainOf(c, ""), true, &tok, reason.ProofMismatch},
		{"a call, the first stamp's proof is other text", chainOf("anything", c), true, &tok, reason.OK},
		{"a call, a stamp holding the token itself", chainOf("", tok), true, &tok, reason.ProofMismatch},
		{"a call of one stamp", chainOf(c), true, &tok, reason.OK},
		// A proof that does not read is none received.
		{"an unreadable proof beside a stamp that holds none", chainOf("", ""), true, &unreadable, reason.OK},
		{"an unreadable proof beside a commitment", chainOf("", c), true, &unreadable, reason.ProofMismatch},
		{"an unreadable proof beside the commitment to its own bytes", chainOf("", ofUnreadable), true, &unreadable,
			reason.ProofMismatch},
		{"a token that is not base64url beside a stamp that holds none", chainOf("", ""), true, &notBase64, reason.OK},
		{"a token that is not base64url beside a commitment", chainOf("", c), true, &notBase64, reason.ProofMismatch},
		// A response: the stamp before the last commits, and the last is not compared.
		{"a response, the stamp before the last commits", chainOf("", c, ""), false, &tok, reason.OK},
		{"a response, the response stamp commits too", chainOf("", c, c), false, &tok, reason.OK},
		{"a response, the response stamp holds other text", chainOf("", c, "x"), false, &tok, reason.OK},
		{"a response, only the response stamp commits", chainOf("", "", c), false, &tok, reason.ProofMismatch},
		{"a response, only the first stamp commits", chainOf(c, "", ""), false, &tok, reason.ProofMismatch},
		{"a response, the proof dropped", chainOf("", c, ""), false, nil, reason.ProofMismatch},
		{"a response of two stamps", chainOf(c, ""), false, &tok, reason.OK},
		{"a response of one stamp, with a proof", chainOf(c), false, &tok, reason.ProofMismatch},
		{"a response of one stamp, with none", chainOf(""), false, nil, reason.ProofMismatch},
		{"no stamps", nil, true, nil, reason.ProofMismatch},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, code := chaincheck.Proof(tt.chain, tt.inRoute, tt.tok)
			if code != tt.want {
				t.Fatalf("Proof = %s, want %s", code, tt.want)
			}
			// What check 12 is then handed: the proof received when it read and matched, and otherwise none.
			wantProof := code == reason.OK && tt.tok != nil && *tt.tok == tok
			if (got != nil) != wantProof {
				t.Fatalf("Proof handed on %v", got)
			}
			if got != nil && got.RootID != "r1" {
				t.Fatalf("Proof handed on another proof: %+v", got)
			}
		})
	}
}

// TestSuspect pins whom a result names with no peer: the last stamp for OK and for a call's unproven route, and
// no one for a response's unproven route, a proof mismatch and every other code.
func TestSuspect(t *testing.T) {
	last := stamp.Stamp{Svc: "orders", Inst: "ord-1"}
	for _, tt := range []struct {
		code    reason.Code
		inRoute bool
		named   bool
	}{
		{reason.OK, true, true},
		{reason.OK, false, true},
		{reason.PathNotAllowed, true, true},
		{reason.PathNotAllowed, false, false},
		{reason.ProofMismatch, true, false},
		{reason.ProofMismatch, false, false},
		{reason.BadSignature, true, false},
		{reason.BindingMismatch, true, false},
		{reason.ExtensionMismatch, true, false},
		{reason.Replay, true, false},
		{reason.PeerMismatch, true, false},
		{reason.PolicyExpired, true, false},
	} {
		svc, inst := chaincheck.Suspect(tt.code, tt.inRoute, last)
		if tt.named && (svc != "orders" || inst != "ord-1") || !tt.named && (svc != "" || inst != "") {
			t.Errorf("Suspect(%s, inRoute %v) = %q, %q", tt.code, tt.inRoute, svc, inst)
		}
	}
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.Decode(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
