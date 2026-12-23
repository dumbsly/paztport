// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/handover"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// The core's replays of v5.json live in stamp, verify, offline, session, policy and keys. As spec/README.md's
// Conformance section says of the SDKs that do not implement it, the MCP profile's sections are not replayed:
// recordedLocalStep, responseAttestation, sessionParams, sessionResult, bindMcpCall and bindResult. The member
// influence, the extension's sections, is replayed by the influence package, and its recordedCall by offline.

// TestVectors replays v5.json's verify cases. Each builds its Config directly, with a fixed clock, a fresh
// MemoryNonceCache of the case's nonceTtlMs and the extension settings the case gives, runs the verifier uses times
// against that one cache, each use sent by its peer with the proof the case gives that use, and expects the last
// result, its hand-over included. Where a case states keySpent, the cache is then asked for the case's nonce key
// once, at the case's now, and must have seen it exactly when keySpent says; and no case refused at check 8b,
// PROOF_MISMATCH, has spent its key, whether or not it states keySpent. A case reads only its tokens, never the
// readable values beside them. A case that carries keyrings or roots gives the
// pinning factory's policyNotAfter for them: the earlier of the latest keyring notAfter and the latest root notAfter.
func TestVectors(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	cases := v5.Get("verify")
	if cases.Len() != 139 {
		t.Fatalf("v5.json has %d verify cases, want 139", cases.Len())
	}
	// The codes the section exists for, from its data, so that a filtered run still checks they occur.
	occur := map[reason.Code]bool{}
	cases.Each(func(_ string, c vectors.Node) { occur[reason.Code(c.Get("expected").Get("reason").Str())] = true })
	for _, code := range []reason.Code{
		reason.ExtensionMismatch, reason.ExtensionNotAllowed, reason.ExtensionRequired, reason.PeerMismatch,
		reason.ProofMismatch, reason.BrokenLink, reason.BadSignature, reason.PathNotAllowed,
	} {
		if !occur[code] {
			t.Fatalf("no verify case expects %s", code)
		}
	}
	stated, mismatches := 0, 0
	cases.Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
			if c.Has("keyrings") || c.Has("roots") {
				policyNotAfter := c.Get("policyNotAfter").Int()
				got := pinnedNotAfter(keyrings(t, c, policyNotAfter), roots(t, v5.With(t), c, policyNotAfter))
				if got != policyNotAfter {
					t.Fatalf("the members give policyNotAfter %d, the case %d", got, policyNotAfter)
				}
			}
			got, spent := replaySpending(t, v5.With(t), c)
			matches(t, got, c)
			if got.OK() != (got.Reason == reason.OK) {
				t.Fatalf("OK() = %t for %s", got.OK(), got.Reason)
			}
			if c.Has("keySpent") {
				stated++
				if spent != c.Get("keySpent").Bool() {
					t.Fatalf("the nonce key is spent: %t, want %t", spent, c.Get("keySpent").Bool())
				}
			}
			if got.Reason == reason.ProofMismatch {
				mismatches++
				if spent {
					t.Fatal("a request refused at check 8b spent its nonce key")
				}
			}
		})
	})
	if stated != 30 || mismatches != 19 {
		t.Fatalf("%d cases state keySpent and %d are PROOF_MISMATCH; want 30 and 19", stated, mismatches)
	}
}

// matches checks got against what case c expects: its reason and suspect, and its hand-over, which is null for
// none, and otherwise verified and as handover.Expected reads it.
func matches(t *testing.T, got verify.Result, c vectors.Node) {
	t.Helper()
	if plain, want := withoutHandOver(got), expected(c); plain != want {
		t.Fatalf("Verify = %+v, want %+v", plain, want)
	}
	want := handover.Expected(t, c.Get("expected").Get("handOver").Raw())
	if want != nil && (got.HandOver == nil || !got.HandOver.Verified()) {
		t.Fatalf("Verify handed over %v, want a verified hand-over", got.HandOver)
	}
	handover.Match(t, "Verify", got.HandOver, want)
}

// withoutHandOver returns r without its hand-over, for comparing the rest with ==.
func withoutHandOver(r verify.Result) verify.Result {
	r.HandOver = nil
	return r
}

// TestVectorsReadTheOptionalArrays checks that the replay reads the keyrings and roots a case may carry,
// beside the committed cases that carry them: every verify case written in the single form, its keyring and its
// policy's root written as the arrays, each member until the case's policyNotAfter, gives its recorded answer, with its
// keyring whole or split one service to a keyring. And what the arrays pin is what is used: without the
// keyring that holds a signer's key the chain is BAD_SIGNATURE, and with another policy's root in place of
// the one the proof comes from it is PATH_NOT_ALLOWED; so it is under a root past its window.
func TestVectorsReadTheOptionalArrays(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	v5.Get("verify").Each(func(name string, c vectors.Node) {
		if c.Has("keyrings") || c.Has("roots") {
			return // already written as arrays: TestVectors replays it
		}
		for _, split := range []bool{false, true} {
			t.Run(name+", split "+strconv.FormatBool(split), func(t *testing.T) {
				c := c.With(t)
				window := string(c.Get("policyNotAfter").Raw())
				matches(t, replay(t, v5.With(t), asArrays(c, window, split)), c)
			})
		}
	})
	var ok vectors.Node
	v5.Get("verify").Each(func(name string, c vectors.Node) {
		if name == "mcp call ok" {
			ok = c
		}
	})
	window := string(ok.Get("policyNotAfter").Raw())
	split := asArrays(ok, window, true)
	var some []string
	for i := range split.Get("keyrings").Len() {
		if i != 1 {
			some = append(some, string(split.Get("keyrings").Index(i).Raw()))
		}
	}
	short := split.Rewrite([]string{"keyrings"},
		vectors.Member{Name: "keyrings", Text: "[" + strings.Join(some, ", ") + "]"})
	if got := replay(t, v5, short); got.Reason != reason.BadSignature {
		t.Errorf("without the second keyring: Verify = %+v, want BAD_SIGNATURE", got)
	}
	elsewhere := asArrays(ok, window, false).Rewrite([]string{"roots"},
		vectors.Member{Name: "roots", Text: `[{"policy": "server", "notAfter": ` + window + `}]`})
	if got := replay(t, v5, elsewhere); got.Reason != reason.PathNotAllowed {
		t.Errorf("under another policy's root: Verify = %+v, want PATH_NOT_ALLOWED", got)
	}
	past := strconv.FormatInt(ok.Get("now").Int()-1, 10)
	if got := replay(t, v5, asArrays(ok, past, false)); got.Reason != reason.BadSignature {
		t.Errorf("under members past their windows: Verify = %+v, want BAD_SIGNATURE", got)
	}
	lapsed := asArrays(ok, window, false).Rewrite([]string{"roots"},
		vectors.Member{Name: "roots", Text: `[{"policy": "client", "notAfter": ` + past + `}]`})
	if got := replay(t, v5, lapsed); got.Reason != reason.PathNotAllowed {
		t.Errorf("under a root past its window: Verify = %+v, want PATH_NOT_ALLOWED", got)
	}
}

// TestVectorsRefuseALiveMemberWithNoWindow checks that the replay stops at a verify case whose keyring or
// root has no notAfter, a shape the format gives only offline cases, rather than pinning it with a window
// of its own choosing.
func TestVectorsRefuseALiveMemberWithNoWindow(t *testing.T) {
	v5 := vectors.Load(t, "v5.json")
	var ok vectors.Node
	v5.Get("verify").Each(func(name string, c vectors.Node) {
		if name == "mcp call ok" {
			ok = c
		}
	})
	window := string(ok.Get("policyNotAfter").Raw())
	single := ok.Get("policyNotAfter").Int()
	arrays := asArrays(ok, window, false)
	keyringless := arrays.Rewrite([]string{"keyrings"},
		vectors.Member{Name: "keyrings", Text: `[{"keyring": ` + string(ok.Get("keyring").Raw()) + `}]`})
	rootless := arrays.Rewrite([]string{"roots"},
		vectors.Member{Name: "roots", Text: `[{"policy": ` + string(ok.Get("policy").Raw()) + `}]`})
	for _, tt := range []struct {
		name string
		pin  func(tb testing.TB)
		want string
	}{
		{"a keyring", func(tb testing.TB) { keyrings(tb, keyringless.With(tb), single) }, "keyrings[0] has no"},
		{"a root", func(tb testing.TB) { roots(tb, v5.With(tb), rootless.With(tb), single) }, "roots[0] has no"},
	} {
		if got := fatal(t, tt.pin); !strings.Contains(got, tt.want) {
			t.Errorf("%s with no notAfter: the replay failed with %q, want %q", tt.name, got, tt.want)
		}
	}
}

// stopped stands in for a test so a check can watch a helper fail one.
type stopped struct {
	testing.TB
	message string
}

func (s *stopped) Helper() {}

func (s *stopped) Fatalf(format string, args ...any) {
	s.message = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// fatal runs f against a stand-in test and returns the message f stopped it with, or "" when it did not.
func fatal(t *testing.T, f func(tb testing.TB)) string {
	t.Helper()
	s := &stopped{TB: t}
	done := make(chan struct{})
	go func() {
		defer close(done)
		f(s)
	}()
	<-done
	return s.message
}

// pinnedNotAfter returns what the pinning factory gives for keyrings and roots: the earlier of the latest
// keyring notAfter and the latest root notAfter.
func pinnedNotAfter(keyrings []verify.PinnedKeyring, roots []verify.PinnedRoot) int64 {
	var latestKeyring, latestRoot int64
	for i, k := range keyrings {
		if i == 0 || k.NotAfter > latestKeyring {
			latestKeyring = k.NotAfter
		}
	}
	for i, r := range roots {
		if i == 0 || r.NotAfter > latestRoot {
			latestRoot = r.NotAfter
		}
	}
	return min(latestKeyring, latestRoot)
}

// replay runs case c of v5.json's verify section and returns the last result: see replaySpending.
func replay(t *testing.T, v5, c vectors.Node) verify.Result {
	t.Helper()
	got, _ := replaySpending(t, v5, c)
	return got
}

// replaySpending runs case c of v5.json's verify section and returns the last result, and whether the case's
// nonce key is then spent: the case's cache, asked for the key once after the last use, at the case's now, had
// seen it. A case with no nonce key has none to spend. Its settings act on the case's actsOn and, where
// allowedExtensions is not null, carry only those names; each use is sent by the case's peer, or by peers[i] for
// use i, and receives the proof proofOf gives that use.
func replaySpending(t *testing.T, v5, c vectors.Node) (verify.Result, bool) {
	t.Helper()
	now, policyNotAfter := c.Get("now").Int(), c.Get("policyNotAfter").Int()
	nonces := verify.NewMemoryNonceCache(c.Get("nonceTtlMs").Int())
	cfg := verify.Config{
		Keyrings:       keyrings(t, c, policyNotAfter),
		Roots:          roots(t, v5, c, policyNotAfter),
		PolicyNotAfter: policyNotAfter,
		AllowedOrigins: c.Get("allowedOrigins").Strs(),
		Sess:           c.Get("sess").Str(),
		Nonces:         nonces,
		Now:            func() int64 { return now },
		CallMaxAgeMs:   c.Get("callMaxAgeMs").Int(),
		RunMaxAgeMs:    c.Get("runMaxAgeMs").Int(),
		Extensions:     handover.Settings(t, c.Get("actsOn").Raw(), c.Get("allowedExtensions").Raw()),
	}
	in := verify.Input{
		Chain:           optional(c.Get("chainToken")),
		ExpectedBind:    optional(c.Get("expectedBind")),
		Blocks:          optional(c.Get("blocksToken")),
		Receiver:        c.Get("receiver").Str(),
		ReceiverInRoute: c.Get("receiverInRoute").Bool(),
		NonceKey:        optional(c.Get("nonceKey")),
	}
	uses := c.Get("uses").Int()
	if uses < 1 {
		t.Fatalf("the case runs %d times", uses)
	}
	if c.Has("peers") && (c.Has("peer") || int64(c.Get("peers").Len()) != uses) {
		t.Fatalf("the case gives peers and peer, or %d peers for %d uses", c.Get("peers").Len(), uses)
	}
	v := verify.New(cfg)
	var got verify.Result
	for i := range uses {
		var peer vectors.Node
		if c.Has("peers") {
			peer = c.Get("peers").Index(int(i))
		} else {
			peer = c.Get("peer")
		}
		in.Peer = nil
		if !peer.IsNull() {
			in.Peer = &verify.Peer{Svc: peer.Get("svc").Str(), Inst: peer.Get("inst").Str()}
		}
		in.Proof = proofOf(t, v5, c, int(i), int(uses))
		var err error
		if got, err = v.Verify(t.Context(), in); err != nil {
			t.Fatalf("Verify: %v", err)
		}
	}
	if in.NonceKey == nil {
		return got, false
	}
	spent, err := nonces.SeenBefore(t.Context(), *in.NonceKey, now)
	if err != nil {
		t.Fatalf("the nonce cache: %v", err)
	}
	return got, spent
}

// proofOf returns the token of the proof use i of case c receives, nil for none (spec README, v5.json): the
// case's proofToken, the token received as it is, where it has one, the same for every use; otherwise the proof
// of proofRoutes[i] in the case's policy, where it has proofRoutes, one for each use, the last of them being
// proofRoute; otherwise the proof of proofRoute. A null route is no proof received.
func proofOf(t testing.TB, v5, c vectors.Node, i, uses int) *string {
	t.Helper()
	if c.Has("proofToken") {
		if c.Has("proofRoutes") {
			t.Fatal("the case gives a proofToken and proofRoutes")
		}
		return optional(c.Get("proofToken"))
	}
	route := c.Get("proofRoute")
	if c.Has("proofRoutes") {
		routes := c.Get("proofRoutes")
		if routes.Len() != uses || string(routes.Index(uses-1).Raw()) != string(route.Raw()) {
			t.Fatalf("the case gives %d proofRoutes for %d uses, or its proofRoute is not the last", routes.Len(), uses)
		}
		route = routes.Index(i)
	}
	if route.IsNull() {
		return nil
	}
	tok := v5.Get("policies").Get(c.Get("policy").Str()).Get("proofTokens").Get(route.Str()).Str()
	return &tok
}

// expected returns the result case c expects.
func expected(c vectors.Node) verify.Result {
	e := c.Get("expected")
	return verify.Result{
		Reason:      reason.Code(e.Get("reason").Str()),
		SuspectSvc:  e.Get("suspectSvc").Str(),
		SuspectInst: e.Get("suspectInst").Str(),
	}
}

// keyrings returns the keyrings case c pins: its keyrings, which replace keyring, each until its own
// notAfter, which a live member always has; otherwise its one keyring, until single.
func keyrings(t testing.TB, c vectors.Node, single int64) []verify.PinnedKeyring {
	t.Helper()
	if !c.Has("keyrings") {
		return []verify.PinnedKeyring{{Keys: keyring(t, c.Get("keyring")), NotAfter: single}}
	}
	if c.Has("keyring") {
		t.Fatal("the case gives keyrings and keyring, which keyrings replace")
	}
	var out []verify.PinnedKeyring
	for i := range c.Get("keyrings").Len() {
		k := c.Get("keyrings").Index(i)
		notAfter := window(t, k, "keyrings", i)
		out = append(out, verify.PinnedKeyring{Keys: keyring(t, k.Get("keyring")), NotAfter: notAfter})
	}
	return out
}

// roots returns the roots case c pins: its roots, each a policy's root until its own notAfter, which a
// live member always has; otherwise its policy's root, until single. With roots, policy names only where
// the case's proof comes from.
func roots(t testing.TB, v5, c vectors.Node, single int64) []verify.PinnedRoot {
	t.Helper()
	if !c.Has("roots") {
		return []verify.PinnedRoot{pinnedRoot(t, v5, c.Get("policy").Str(), single)}
	}
	var out []verify.PinnedRoot
	for i := range c.Get("roots").Len() {
		r := c.Get("roots").Index(i)
		out = append(out, pinnedRoot(t, v5, r.Get("policy").Str(), window(t, r, "roots", i)))
	}
	return out
}

// keyring returns the keyring ring names: each service to the key of the name it maps to, a key of the file's
// own, which is checked against the rule that derives it, or one of otherKeys, a key text the verifier cannot
// use. A malformed text is never a keyring's: no verify case names one.
func keyring(t testing.TB, ring vectors.Node) policy.Keyring {
	t.Helper()
	other := vectors.Load(t, "v5.json").Get("otherKeys")
	k := policy.Keyring{}
	for _, svc := range ring.Names() {
		name := ring.Get(svc).Str()
		if !other.Has(name) {
			_, pub := vectorkey.Vector(t, name)
			k[svc] = pub
			continue
		}
		pub, err := keys.ParsePublic(other.Get(name).Str())
		if err != nil {
			t.Fatalf("the keyring names %q, which is not a key text: %v", name, err)
		}
		if pub.Usable() {
			t.Fatalf("otherKeys' %q is a key the SDK can use", name)
		}
		k[svc] = pub
	}
	return k
}

// pinnedRoot returns the root of v5.json's policy name, until notAfter.
func pinnedRoot(t testing.TB, v5 vectors.Node, name string, notAfter int64) verify.PinnedRoot {
	t.Helper()
	p := v5.Get("policies").Get(name)
	root, err := b64.Decode(p.Get("root").Str())
	if err != nil {
		t.Fatalf("the policy's root: %v", err)
	}
	return verify.PinnedRoot{Root: root, RootID: p.Get("rootId").Str(), NotAfter: notAfter}
}

// window returns live member i of the case's array name: its notAfter, failing t when it gives none.
func window(t testing.TB, m vectors.Node, name string, i int) int64 {
	t.Helper()
	if !m.Has("notAfter") {
		t.Fatalf("%s[%d] has no notAfter: a live member always has a window", name, i)
	}
	return m.Get("notAfter").Int()
}

// asArrays returns case c with its keyring written as keyrings, whole or split one service to a keyring,
// and its policy's root as roots, each member until notAfter, a JSON number's text.
func asArrays(c vectors.Node, notAfter string, split bool) vectors.Node {
	ring := c.Get("keyring")
	var parts []string
	if split {
		for _, svc := range ring.Names() {
			parts = append(parts, `{`+strconv.Quote(svc)+`: `+string(ring.Get(svc).Raw())+`}`)
		}
	} else {
		parts = append(parts, string(ring.Raw()))
	}
	var members []string
	for _, part := range parts {
		members = append(members, `{"keyring": `+part+`, "notAfter": `+notAfter+`}`)
	}
	return c.Rewrite([]string{"keyring"},
		vectors.Member{Name: "keyrings", Text: "[" + strings.Join(members, ", ") + "]"},
		vectors.Member{Name: "roots", Text: `[{"policy": ` + string(c.Get("policy").Raw()) + `, "notAfter": ` +
			notAfter + `}]`})
}

// optional returns n's string, or nil when n is null.
func optional(n vectors.Node) *string {
	if n.IsNull() {
		return nil
	}
	s := n.Str()
	return &s
}
