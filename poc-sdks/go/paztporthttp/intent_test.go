// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package paztporthttp_test

import (
	"slices"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/influence"
	"github.com/dumbsly/paztport/poc-sdks/go/intent"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// intentNow is the time the intent tests' material is made and their stamps signed at.
const intentNow int64 = 1767225600000

// actingOn returns settings that act on names and carry any name.
func actingOn(t testing.TB, names ...string) verify.Extensions {
	t.Helper()
	ext, err := verify.NewExtensions(names)
	if err != nil {
		t.Fatal(err)
	}
	return ext
}

// purchase returns the facts the intent tests' origin states.
func purchase(t testing.TB) intent.Facts {
	t.Helper()
	f, err := intent.NewFacts(intent.Int("amount", 100), intent.Str("order", "123"))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

// purchaseItem is the item purchase's facts are written as.
const purchaseItem = `{"facts":{"amount":100,"order":"123"}}`

// statingOrigin returns gateway's caller, an origin with settings ext and no verifier; its stamper counts in
// signed each stamp it signs.
func statingOrigin(t *testing.T, ext verify.Extensions, signed *int) *paztporthttp.Caller {
	t.Helper()
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return &paztporthttp.Caller{
		Stamper: &stamp.Stamper{Svc: "gateway", Inst: "gw-1", Key: priv, Origin: true,
			NewRID: func() string { return "rid-1" }, Now: func() int64 {
				*signed++
				return intentNow
			}},
		Extensions: ext,
	}
}

// TestAnOriginPutsTheFactsInItsBlock states facts at an origin that acts on intent: its one block names intent
// alone, with the facts as its one item, and its stamp commits to that block.
func TestAnOriginPutsTheFactsInItsBlock(t *testing.T) {
	signed := 0
	o, err := statingOrigin(t, actingOn(t, intent.Name), &signed).
		StampWithFacts("POST", "/orders", "orders", nil, nil, purchase(t))
	if err != nil {
		t.Fatal(err)
	}
	bs := sentBlocks(t, o)
	if len(bs) != 1 || !slices.Equal(bs[0].Names(), []string{intent.Name}) {
		t.Fatalf("the origin sends %d blocks, the first naming %q; want one naming intent alone", len(bs), bs[0].Names())
	}
	if items, _ := bs[0].Items(intent.Name); !slices.Equal(items, []string{purchaseItem}) {
		t.Fatalf("the block holds %q under intent, want the one item %q", items, purchaseItem)
	}
	if signed != 1 || o.Sent[0].Ext == "" {
		t.Fatalf("signed %d stamps, the origin's ext %q; want one stamp committing to the block", signed, o.Sent[0].Ext)
	}
}

// TestAnOriginThatActsOnBothSendsOneBlockWithBoth states facts at an origin that also acts on influence: one
// block names influence with what the origin added and intent with the facts, and requires what the origin
// requires of the receiver.
func TestAnOriginThatActsOnBothSendsOneBlockWithBoth(t *testing.T) {
	added := entries(callerCase(t, "each label becomes an entry").Get("added"))
	for name, added := range map[string][]influence.Entry{"what it added": added, "nothing added": nil} {
		t.Run(name, func(t *testing.T) {
			signed := 0
			caller := statingOrigin(t, actingOn(t, influence.Name, intent.Name), &signed)
			caller.Requires = map[string][]string{"orders": {intent.Name}}
			o, err := caller.StampWithFacts("POST", "/orders", "orders", nil, added, purchase(t))
			if err != nil {
				t.Fatal(err)
			}
			withoutFacts, err := influence.RequestBlock(added, nil)
			if err != nil {
				t.Fatal(err)
			}
			wantInfluence, _ := withoutFacts.Items(influence.Name)
			bs := sentBlocks(t, o)
			if len(bs) != 1 || !slices.Equal(bs[0].Names(), []string{influence.Name, intent.Name}) {
				t.Fatalf("the origin sends %d blocks, the first naming %q; want one naming both", len(bs), bs[0].Names())
			}
			if got, named := bs[0].Items(influence.Name); !named || !slices.Equal(got, wantInfluence) {
				t.Fatalf("the block holds %q under influence, named %t, want %q", got, named, wantInfluence)
			}
			if got, _ := bs[0].Items(intent.Name); !slices.Equal(got, []string{purchaseItem}) {
				t.Fatalf("the block holds %q under intent, want the one item %q", got, purchaseItem)
			}
			if !slices.Equal(bs[0].Requires(), []string{intent.Name}) {
				t.Fatalf("the block requires %q, want intent", bs[0].Requires())
			}
		})
	}
}

// TestOnlyAnOriginStatesIntent signs nothing for facts at a hop that is no origin, though it acts on intent: an
// item in a later block would be that hop's own statement. The same hop's call without facts is signed.
func TestOnlyAnOriginStatesIntent(t *testing.T) {
	signed := 0
	hop := hopCaller(t, actingOn(t, intent.Name), &signed)
	o, err := hop.StampWithFacts("POST", "/pay", "payment", nil, nil, purchase(t))
	wantNothingSigned(t, o, err, signed)

	if _, err := hop.Stamp("POST", "/pay", "payment", nil, forwarded(t), nil); err != nil || signed != 1 {
		t.Fatalf("the hop's call without facts: %v, signed %d; want one stamp", err, signed)
	}
}

// TestStatingIntentNeedsSettingsThatActOnIntent signs nothing for facts at an origin whose settings do not act
// on intent, whether or not they act on influence: a name in a block's items says its signer acts on it.
func TestStatingIntentNeedsSettingsThatActOnIntent(t *testing.T) {
	for name, ext := range map[string]verify.Extensions{
		"acting on nothing": {}, "acting on influence": actingOn(t, influence.Name),
	} {
		signed := 0
		o, err := statingOrigin(t, ext, &signed).StampWithFacts("POST", "/orders", "orders", nil, nil, purchase(t))
		t.Log(name)
		wantNothingSigned(t, o, err, signed)
	}
}

// TestAnOriginWithNoFactsStatesNone signs nothing for facts that hold none, and Stamp, the call for an origin
// with no facts, signs the block it signed before intent, whatever the origin's settings: the empty block, or
// influence's alone.
func TestAnOriginWithNoFactsStatesNone(t *testing.T) {
	signed := 0
	origin := statingOrigin(t, actingOn(t, intent.Name), &signed)
	o, err := origin.StampWithFacts("POST", "/orders", "orders", nil, nil, intent.Facts{})
	wantNothingSigned(t, o, err, signed)

	for name, ext := range map[string]verify.Extensions{
		"acting on intent": actingOn(t, intent.Name), "acting on both": actingOn(t, influence.Name, intent.Name),
	} {
		signed := 0
		o, err := statingOrigin(t, ext, &signed).Stamp("POST", "/orders", "orders", nil, paztporthttp.Inbound{}, nil)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := stamp.EmptyBlock
		if ext.ActsOnName(influence.Name) {
			if want, err = influence.RequestBlock(nil, nil); err != nil {
				t.Fatal(err)
			}
		}
		if bs := sentBlocks(t, o); bs[0].Commit() != want.Commit() {
			t.Errorf("%s: Stamp signs %s, want %s", name, bs[0].Wire(), want.Wire())
		}
	}
}

// shop is policy material made for one test: a policy key, the keys of gateway, orders and payment, a keyring
// and a root that allows gateway/orders and gateway/orders/payment, and the proof of each route.
type shop struct {
	pin     string
	keys    map[string]keys.Private
	keyring policy.KeyringFile
	root    policy.Root
	proofs  map[string]policy.Proof
}

// newShop makes a shop's material, current for an hour after intentNow.
func newShop(t *testing.T) shop {
	t.Helper()
	gen := func() keys.Private {
		k, err := keys.Generate()
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	policyKey := gen()
	s := shop{pin: policyKey.Public().Text(), keys: map[string]keys.Private{}}
	services := map[string]string{}
	for _, svc := range []string{"gateway", "orders", "payment"} {
		s.keys[svc] = gen()
		services[svc] = s.keys[svc].Public().Text()
	}
	const notAfter, rootID = intentNow + 3600000, "root-1"
	var err error
	if s.keyring, err = policy.SignKeyring(services, s.pin, notAfter, policyKey); err != nil {
		t.Fatal(err)
	}
	// A tree of two leaves: gateway/orders on the left, gateway/orders/payment on the right.
	routes := []string{"gateway/orders", "gateway/orders/payment"}
	salts := [][]byte{make([]byte, 16), slices.Repeat([]byte{1}, 16)}
	leaves := make([][]byte, 2)
	for i, route := range routes {
		if leaves[i], err = policy.LeafHash(salts[i], route); err != nil {
			t.Fatal(err)
		}
	}
	s.proofs = map[string]policy.Proof{
		routes[0]: {LeafSalt: b64.Encode(salts[0]), Siblings: []string{b64.Encode(leaves[1])}, Dirs: "L", RootID: rootID},
		routes[1]: {LeafSalt: b64.Encode(salts[1]), Siblings: []string{b64.Encode(leaves[0])}, Dirs: "R", RootID: rootID},
	}
	if s.root, err = policy.SignRoot(policy.NodeHash(leaves[0], leaves[1]), rootID, notAfter, policyKey); err != nil {
		t.Fatal(err)
	}
	return s
}

// caller returns svc's caller, with settings ext and the proof of route.
func (s shop) caller(svc string, origin bool, ext verify.Extensions, route string) *paztporthttp.Caller {
	return &paztporthttp.Caller{
		Stamper: &stamp.Stamper{Svc: svc, Inst: svc + "-1", Key: s.keys[svc], Origin: origin,
			NewRID: func() string { return "rid-1" }, Now: func() int64 { return intentNow }},
		Bundle:     policy.ProofBundle{Service: svc, RootID: s.root.RootID, Proofs: map[string]policy.Proof{route: s.proofs[route]}},
		Extensions: ext,
	}
}

// receiver returns svc's receiver, whose verifier is pinned to the shop's material, allows gateway as an origin
// and has settings ext.
func (s shop) receiver(t *testing.T, svc string, ext verify.Extensions) *paztporthttp.Receiver {
	t.Helper()
	cfg, err := verify.Pinned([]policy.KeyringFile{s.keyring}, []policy.Root{s.root}, s.pin, verify.Config{
		AllowedOrigins: []string{"gateway"},
		Nonces:         verify.NewMemoryNonceCache(verify.NonceTTLMs),
		Now:            func() int64 { return intentNow },
		CallMaxAgeMs:   verify.CallMaxAgeMs,
		RunMaxAgeMs:    verify.RunMaxAgeMs,
		Extensions:     ext,
	})
	if err != nil {
		t.Fatal(err)
	}
	return &paztporthttp.Receiver{Name: svc, Verifier: verify.New(cfg),
		Stamper: &stamp.Stamper{Svc: svc, Inst: svc + "-1", Key: s.keys[svc], Now: func() int64 { return intentNow }}}
}

// received returns the request a receiver reads from the call o stamped.
func received(method, target string, body []byte, o paztporthttp.Outbound) paztporthttp.InboundRequest {
	return paztporthttp.NewInboundRequest(method, target, body, func(name string) []string {
		for _, h := range o.Headers {
			if h.Name == name {
				return []string{h.Value}
			}
		}
		return nil
	})
}

// purchased sends a purchase through the shop: gateway, the origin, states the facts in its call to orders, and
// orders, which acts on no extension, verifies that call and stamps its own to payment with body. It returns
// payment's request.
func purchased(t *testing.T, s shop, body []byte) paztporthttp.InboundRequest {
	t.Helper()
	toOrders, err := s.caller("gateway", true, actingOn(t, intent.Name), "gateway/orders").
		StampWithFacts("POST", "/orders", "orders", nil, nil, purchase(t))
	if err != nil {
		t.Fatal(err)
	}
	atOrders := s.receiver(t, "orders", verify.Extensions{}).
		Accept(t.Context(), received("POST", "/orders", nil, toOrders), nil, paztporthttp.ModeEnforce)
	if atOrders.Refusal != nil || !atOrders.Verified {
		t.Fatalf("orders did not verify the origin's call: %+v", atOrders.Result)
	}
	toPayment, err := s.caller("orders", false, verify.Extensions{}, "gateway/orders/payment").
		Stamp("POST", "/pay", "payment", body, atOrders.Inbound, nil)
	if err != nil {
		t.Fatal(err)
	}
	return received("POST", "/pay", body, toPayment)
}

// TestAReceiverTwoHopsOnReadsTheFactsTheOriginStated sends the facts an origin states through a hop that does
// not act on intent to a receiver that does: its verified hand-over holds the facts the handler requires, each
// with the value the origin stated, and requiring a fact the origin did not state is INTENT_MISSING.
func TestAReceiverTwoHopsOnReadsTheFactsTheOriginStated(t *testing.T) {
	s := newShop(t)
	req := purchased(t, s, []byte(`{"amount":100}`))
	a := s.receiver(t, "payment", actingOn(t, intent.Name)).Accept(t.Context(), req, nil, paztporthttp.ModeEnforce)
	if a.Refusal != nil || !a.Verified {
		t.Fatalf("payment did not verify the request: %+v", a.Result)
	}
	if code := intent.Require(a.HandOver, []string{"amount", "order"}); code != reason.OK {
		t.Fatalf("Require = %s, want OK", code)
	}
	under, _ := a.HandOver.Under(intent.Name)
	read := intent.ReadRequest(under)
	if !read.Reads() || !slices.Equal(read.Facts.Names(), []string{"amount", "order"}) {
		t.Fatalf("the hand-over reads %t as the facts %q", read.Reads(), read.Facts.Names())
	}
	if n, ok := read.Facts.Int("amount"); !ok || n != 100 {
		t.Errorf("amount = %d, %t, want 100", n, ok)
	}
	if order, ok := read.Facts.Str("order"); !ok || order != "123" {
		t.Errorf("order = %q, %t, want 123", order, ok)
	}
	if code := intent.Require(a.HandOver, []string{"amount", "customer"}); code != reason.IntentMissing {
		t.Errorf("Require of a fact the origin did not state = %s, want INTENT_MISSING", code)
	}
}

// TestFactsAlteredOnTheWayAreRefused changes the amount in the origin's block after orders stamped: the origin's
// stamp no longer commits to its block, so payment refuses the request EXTENSION_MISMATCH and is handed nothing.
func TestFactsAlteredOnTheWayAreRefused(t *testing.T) {
	s := newShop(t)
	req := purchased(t, s, []byte(`{"amount":900}`))
	altered, err := stamp.NewBlock(map[string][]string{intent.Name: {`{"facts":{"amount":900,"order":"123"}}`}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Extensions = blocksHeader(t, stamp.Blocks{altered, stamp.EmptyBlock})
	a := s.receiver(t, "payment", actingOn(t, intent.Name)).Accept(t.Context(), req, nil, paztporthttp.ModeEnforce)
	wantRefused(t, a, 403, reason.ExtensionMismatch)
	if code := intent.Require(a.HandOver, []string{"amount"}); code != reason.IntentMissing {
		t.Errorf("Require on the refused request = %s, want INTENT_MISSING", code)
	}
}

// TestAReceiverNotActingOnIntentIsHandedNoFacts serves the same request at a payment whose settings do not act on
// intent: it verifies, but its hand-over holds nothing under intent, so a handler that requires a fact is
// answered INTENT_MISSING.
func TestAReceiverNotActingOnIntentIsHandedNoFacts(t *testing.T) {
	s := newShop(t)
	req := purchased(t, s, nil)
	a := s.receiver(t, "payment", verify.Extensions{}).Accept(t.Context(), req, nil, paztporthttp.ModeEnforce)
	if a.Refusal != nil || !a.Verified {
		t.Fatalf("payment did not verify the request: %+v", a.Result)
	}
	if code := intent.Require(a.HandOver, []string{"amount"}); code != reason.IntentMissing {
		t.Errorf("Require = %s, want INTENT_MISSING", code)
	}
}
