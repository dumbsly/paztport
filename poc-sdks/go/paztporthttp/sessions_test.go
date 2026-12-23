// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package paztporthttp

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/influence"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/session"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// vectorNow is the rules' clock: every material but the expiring ones is current at it.
const vectorNow = 1767225600000

// pspConfig returns the rules' partner psp, pinning shop's policy key and allowing payment as the client's
// origin, with a clock that reads *now, a cap of maxPerPeer and an idle period of idleMs.
func pspConfig(t *testing.T, now *int64, maxPerPeer int, idleMs int64) SessionsConfig {
	t.Helper()
	m := vectors.RulesMaterial(t, "psp")
	kf, err := policy.ParseKeyringFile(m.Keyring)
	if err != nil {
		t.Fatalf("ParseKeyringFile: %v", err)
	}
	root, err := policy.ParseRootFile(m.Root)
	if err != nil {
		t.Fatalf("ParseRootFile: %v", err)
	}
	cert, err := policy.ParseReplyCertFile(m.ReplyCert)
	if err != nil {
		t.Fatalf("ParseReplyCertFile: %v", err)
	}
	entryKey, _ := vectorkey.Rules(t, m.Entry)
	return SessionsConfig{
		Root:           root,
		Keyring:        kf,
		PolicyKey:      policyPin(t, m.PolicyKey),
		Entry:          m.Entry,
		EntryKey:       entryKey,
		ReplyCert:      cert,
		Pinned:         []string{policyPin(t, "shop-policy")},
		ClientOrigins:  []string{"payment"},
		UnsafeDisabled: []string{"POST /refund"},
		MaxPerPeer:     maxPerPeer,
		IdleMs:         idleMs,
		CallMaxAgeMs:   5000,
		RunMaxAgeMs:    5000,
		Nonces:         verify.NewMemoryNonceCache(15000),
		Now:            func() int64 { return *now },
	}
}

func policyPin(t *testing.T, name string) string {
	t.Helper()
	_, pub := vectorkey.Rules(t, name)
	return pub.Text()
}

func newSessions(t *testing.T, cfg SessionsConfig) *Sessions {
	t.Helper()
	s, err := NewSessions(cfg)
	if err != nil {
		t.Fatalf("NewSessions: %v", err)
	}
	return s
}

// rulesPeer returns the rules' client certificate called name, as a receiver reads it.
func rulesPeer(t *testing.T, name string) *PeerCert {
	t.Helper()
	der, addr := vectors.RulesPeer(t, name)
	p := PeerFromCertificate(der, addr)
	return &p
}

// opened returns the reply a 200 answer holds, failing t for any other answer.
func opened(t *testing.T, a Answer) session.Reply {
	t.Helper()
	if a.Status != 200 {
		t.Fatalf("the handshake is answered %d %s", a.Status, a.Body)
	}
	r, err := session.ParseReply(a.Body)
	if err != nil {
		t.Fatalf("ParseReply: %v", err)
	}
	return r
}

// registry is what the sessions hold, read under their lock: each id's peer and when a call last used it,
// and each peer's ids, least recently used first.
type registry struct {
	byID   map[string]string
	byPeer map[string][]string
}

func snapshot(s *Sessions) registry {
	s.mu.Lock()
	defer s.mu.Unlock()
	r := registry{byID: map[string]string{}, byPeer: map[string][]string{}}
	for id, e := range s.byID {
		r.byID[id] = e.peer.issuer + "|" + e.peer.svc + "|" + strconv.FormatInt(e.lastUsed, 10)
	}
	for p, es := range s.byPeer {
		for _, e := range es {
			r.byPeer[p.issuer+"|"+p.svc] = append(r.byPeer[p.issuer+"|"+p.svc], e.id)
		}
	}
	return r
}

func (r registry) equal(o registry) bool {
	return maps.Equal(r.byID, o.byID) && maps.EqualFunc(r.byPeer, o.byPeer, slices.Equal[[]string])
}

func TestNewSessionsRefusesAnUnusableConfig(t *testing.T) {
	now := int64(vectorNow)
	good := pspConfig(t, &now, 2, 60000)
	if _, err := NewSessions(good); err != nil {
		t.Fatalf("NewSessions(good) = %v", err)
	}
	shop := vectors.RulesMaterial(t, "shop")
	shopKeyring, err := policy.ParseKeyringFile(shop.Keyring)
	if err != nil {
		t.Fatalf("ParseKeyringFile: %v", err)
	}
	for _, tc := range []struct {
		name  string
		field string
		edit  func(*SessionsConfig)
	}{
		{"no pinned key", "Pinned", func(c *SessionsConfig) { c.Pinned = nil }},
		{"no client origin", "ClientOrigins", func(c *SessionsConfig) { c.ClientOrigins = []string{} }},
		{"a cap of 0", "MaxPerPeer", func(c *SessionsConfig) { c.MaxPerPeer = 0 }},
		{"a negative cap", "MaxPerPeer", func(c *SessionsConfig) { c.MaxPerPeer = -1 }},
		{"an idle period of 0", "IdleMs", func(c *SessionsConfig) { c.IdleMs = 0 }},
		{"a negative idle period", "IdleMs", func(c *SessionsConfig) { c.IdleMs = math.MinInt64 }},
		{"no nonce cache", "Nonces", func(c *SessionsConfig) { c.Nonces = nil }},
		{"a nonce cache 1 ms short of the two windows", "Nonces", func(c *SessionsConfig) {
			c.Nonces = verify.NewMemoryNonceCache(verify.NonceTTLFor(c.CallMaxAgeMs, c.RunMaxAgeMs) - 1)
		}},
		{"a nonce cache too short once the run window is longer", "Nonces", func(c *SessionsConfig) {
			c.RunMaxAgeMs = 30000
		}},
		{"no clock", "Now", func(c *SessionsConfig) { c.Now = nil }},
		{"no entry service", "Entry", func(c *SessionsConfig) { c.Entry = "" }},
		{"no entry key", "EntryKey", func(c *SessionsConfig) { c.EntryKey = keys.Private{} }},
		{"a call window of 0", "CallMaxAgeMs", func(c *SessionsConfig) { c.CallMaxAgeMs = 0 }},
		{"a negative call window", "CallMaxAgeMs", func(c *SessionsConfig) { c.CallMaxAgeMs = -1 }},
		{"a run window of 0", "RunMaxAgeMs", func(c *SessionsConfig) { c.RunMaxAgeMs = 0 }},
		{"a negative run window", "RunMaxAgeMs", func(c *SessionsConfig) { c.RunMaxAgeMs = -1 }},
		{"another organisation's keyring", "Keyring", func(c *SessionsConfig) { c.Keyring = shopKeyring }},
		{"a keyring under another policy key", "Keyring", func(c *SessionsConfig) {
			c.PolicyKey = policyPin(t, "shop-policy")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := good
			tc.edit(&cfg)
			s, err := NewSessions(cfg)
			if err == nil {
				t.Fatalf("NewSessions = %v, nil; want an error", s)
			}
			if s != nil {
				t.Errorf("NewSessions returns sessions with its error")
			}
			if !strings.Contains(err.Error(), tc.field) {
				t.Errorf("the error %q does not name %s", err, tc.field)
			}
			if strings.Contains(err.Error(), "MCow") {
				t.Errorf("the error %q echoes a key", err)
			}
		})
	}
}

// TestSessionsKeepTheirOwnCopy: the sessions keep the configuration they were given, whatever the caller
// does to its slices and maps afterwards.
func TestSessionsKeepTheirOwnCopy(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 2, 60000)
	cfg.Keyring.Services = maps.Clone(cfg.Keyring.Services)
	s := newSessions(t, cfg)
	cfg.Pinned[0] = policyPin(t, "stranger-policy")
	cfg.UnsafeDisabled[0] = "GET /changed"
	cfg.ClientOrigins[0] = "orders"
	cfg.EntryKey = keys.Private{}
	clear(cfg.Keyring.Services)
	shop := vectors.RulesHandshakeBody(t, "shop")
	req, err := session.ParseRequest(shop)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	a := s.ServeHandshake(shop, rulesPeer(t, "shop"))
	r := opened(t, a)
	if r.Status != session.StatusAttested || len(r.ServerKeyring) == 0 {
		t.Fatalf("the reply is %s with keyring %v after the caller changed its config", r.Status, r.ServerKeyring)
	}
	if got := session.CheckReply(a.Body, req, cfg.PolicyKey, "psp", now, session.Requirement{}); got != session.Attested {
		t.Fatalf("CheckReply = %s after the caller changed its entry key, want %s", got, session.Attested)
	}
	// payment is still the session's origin: its call passes every check up to the route, and has no proof.
	pa, err := s.Accept(t.Context(), boundaryCall(t, r.Sess, now), rulesPeer(t, "shop"))
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if pa.Result == nil || pa.Result.Reason != reason.PathNotAllowed {
		t.Fatalf("a call from payment is %+v after the caller changed its origins; want PATH_NOT_ALLOWED", pa)
	}
	u := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "no-root"), rulesPeer(t, "shop")))
	if len(u.Disabled) != 1 || u.Disabled[0] != "POST /refund" {
		t.Fatalf("the unsafe reply disables %q", u.Disabled)
	}
}

// TestSessionsHoldTheCapUnderConcurrentHandshakes: 64 handshakes at once from one peer never leave it
// more than its cap of live sessions, as read under the lock after each one and by a watcher that reads
// it under the lock throughout, and leave it exactly its cap.
func TestSessionsHoldTheCapUnderConcurrentHandshakes(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, pspConfig(t, &now, 2, 60000))
	body := vectors.RulesHandshakeBody(t, "shop")
	peer := rulesPeer(t, "shop")
	key := peerKey{issuer: peer.Issuer, svc: peer.Peer.Svc}
	done := make(chan struct{})
	watched := make(chan int)
	go func() {
		most := 0
		for {
			s.mu.Lock()
			most = max(most, len(s.byPeer[key]), len(s.byID))
			s.mu.Unlock()
			select {
			case <-done:
				watched <- most
				return
			default:
			}
		}
	}()
	var wg sync.WaitGroup
	var mu sync.Mutex
	ids := map[string]bool{}
	for range 64 {
		wg.Go(func() {
			a := s.ServeHandshake(body, peer)
			if a.Status != 200 {
				t.Errorf("a handshake is answered %d %s", a.Status, a.Body)
				return
			}
			s.mu.Lock()
			live, total := len(s.byPeer[key]), len(s.byID)
			s.mu.Unlock()
			if live > 2 || total > 2 {
				t.Errorf("the peer holds %d live sessions of %d, over its cap of 2", live, total)
			}
			r, err := session.ParseReply(a.Body)
			if err != nil {
				t.Errorf("ParseReply: %v", err)
				return
			}
			mu.Lock()
			ids[r.Sess] = true
			mu.Unlock()
		})
	}
	wg.Wait()
	close(done)
	if most := <-watched; most > 2 {
		t.Errorf("the watcher saw %d live sessions, over the cap of 2", most)
	}
	if len(ids) != 64 {
		t.Errorf("64 handshakes opened %d distinct sessions", len(ids))
	}
	got := snapshot(s)
	if len(got.byID) != 2 || len(got.byPeer) != 1 || len(got.byPeer[peer.Issuer+"|"+peer.Peer.Svc]) != 2 {
		t.Fatalf("after 64 handshakes the sessions hold %v", got)
	}
}

// ruleHandshakeBody returns the body the first handshake of the rules' handshakeErrors case called name posts.
func ruleHandshakeBody(t *testing.T, name string) []byte {
	t.Helper()
	var body []byte
	vectors.Rules(t).Get("handshakeErrors").Each(func(n string, c vectors.Node) {
		if n == name {
			body = c.Get("steps").Index(0).Get("handshake").Get("body").With(t).Hex()
		}
	})
	if body == nil {
		t.Fatalf("the rules have no handshakeErrors case %q with a body", name)
	}
	return body
}

// requestOfLength returns the canonical bytes of shop's handshake request with a service added to its
// keyring, so that they are exactly n bytes long, n at most one past the wire limit. The writer refuses
// bytes over the limit, so the last is added by hand. The keyring's signature no longer covers the
// keyring, so a request that reads opens an unsafe session.
func requestOfLength(t *testing.T, n int) []byte {
	t.Helper()
	const limit = 262144
	if n > limit+1 {
		t.Fatalf("requestOfLength(%d) is more than one past the limit", n)
	}
	req, err := session.ParseRequest(vectors.RulesHandshakeBody(t, "shop"))
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	// The added value is a key text, as every keyring value must be, in a made-up suite: "zz." then base64url
	// of zero bytes, whose text is all "A". Base64url has no text one character longer than a multiple of four,
	// so where the padding would be such a length the service's name takes one character more.
	const stem = "zz."
	req.ClientKeyring = maps.Clone(req.ClientKeyring)
	name := "zz"
	req.ClientKeyring[name] = stem + "AA"
	b, err := req.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	pad := 2 + min(n, limit) - len(b)
	if pad%4 == 1 {
		delete(req.ClientKeyring, name)
		name, pad = "zzz", pad-1
	}
	req.ClientKeyring[name] = stem + strings.Repeat("A", pad)
	if b, err = req.Wire(); err != nil {
		t.Fatalf("Wire: %v", err)
	}
	if n > limit {
		// One byte past the limit, which the writer refuses: the service's name gains a character by hand.
		mark := []byte(`"` + name + `":"`)
		i := bytes.Index(b, mark) + 1
		b = slices.Concat(b[:i], []byte("z"), b[i:])
	}
	if len(b) != n {
		t.Fatalf("the padded request is %d bytes, want %d", len(b), n)
	}
	return b
}

// TestServeHandshakeWireLimit: a body of 262 144 bytes is read, and opens a session; one of 262 145, a
// request's canonical bytes but for its length, is INVALID_PARAMS. With no peer, the body is not read at
// all: one that is no request is NO_SESSION, never INVALID_PARAMS.
func TestServeHandshakeWireLimit(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, pspConfig(t, &now, 16, 60000))
	peer := rulesPeer(t, "shop")

	if a := s.ServeHandshake([]byte("not a request"), nil); a.Status != 400 || string(a.Body) != `{"error":"NO_SESSION"}` {
		t.Fatalf("no peer: %d %s; want 400 NO_SESSION", a.Status, a.Body)
	}
	over := s.ServeHandshake(requestOfLength(t, 262145), peer)
	if over.Status != 400 || string(over.Body) != `{"error":"INVALID_PARAMS"}` {
		t.Fatalf("262 145 bytes: %d %s; want 400 INVALID_PARAMS", over.Status, over.Body)
	}
	if at := opened(t, s.ServeHandshake(requestOfLength(t, 262144), peer)); at.Status != session.StatusUnsafe {
		t.Fatalf("262 144 bytes: %s; want an unsafe session", at.Status)
	}
}

// TestHandshakeReplyIsSignedByTheEntryKey: the reply is in the entry-key form and passes the client's
// check against the partner's pinned policy key and its entry service.
func TestHandshakeReplyIsSignedByTheEntryKey(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 16, 60000)
	s := newSessions(t, cfg)
	body := vectors.RulesHandshakeBody(t, "shop")
	req, err := session.ParseRequest(body)
	if err != nil {
		t.Fatalf("ParseRequest: %v", err)
	}
	a := s.ServeHandshake(body, rulesPeer(t, "shop"))
	r := opened(t, a)
	if r.ServerReplyCert == nil || r.ServerKeyringSig == nil || r.ServerKeyringNotAfter == nil {
		t.Fatalf("the reply is not in the entry-key form: %+v", r)
	}
	if got := session.CheckReply(a.Body, req, cfg.PolicyKey, "psp", now, session.Requirement{}); got != session.Attested {
		t.Fatalf("CheckReply = %s, want %s", got, session.Attested)
	}
	if len(r.Disabled) != 0 {
		t.Fatalf("an attested session disables %q", r.Disabled)
	}
}

// TestHandshakeFromAnUnpinnedClientIsUnsafe: a client whose policy key the partner has not pinned opens
// an unsafe session, however well its material verifies under its own key.
func TestHandshakeFromAnUnpinnedClientIsUnsafe(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 16, 60000)
	cfg.Pinned = []string{policyPin(t, "stranger-policy")}
	s := newSessions(t, cfg)
	r := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), rulesPeer(t, "shop")))
	if r.Status != session.StatusUnsafe {
		t.Fatalf("an unpinned client's session is %s, want unsafe", r.Status)
	}
}

// TestHandshakeWithMaterialPinnedRefusesOpensAnUnsafeSession: client material that Status attests but
// verify.Pinned refuses, here a root the client policy key signed whose root text is not base64url, so that no
// route could be proved against it, opens an unsafe session with the disabled list, never an error, and its
// calls are served unsafe.
func TestHandshakeWithMaterialPinnedRefusesOpensAnUnsafeSession(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 16, 60000)
	s := newSessions(t, cfg)
	shop := vectors.RulesMaterial(t, "shop")
	root, err := policy.ParseRootFile(shop.Root)
	if err != nil {
		t.Fatalf("ParseRootFile: %v", err)
	}
	kf, err := policy.ParseKeyringFile(shop.Keyring)
	if err != nil {
		t.Fatalf("ParseKeyringFile: %v", err)
	}
	pin := policyPin(t, "shop-policy")
	// The SDK's signer takes a root's bytes, so a root whose text is no bytes is signed here, over its own
	// signed bytes.
	root.Root = "not base64url"
	msg, err := policy.RootSigningBytes(root.RootID, root.Root, root.NotAfter, keys.Ed25519)
	if err != nil {
		t.Fatalf("RootSigningBytes: %v", err)
	}
	root.Sig = vectorkey.RawSig(t, "shop-policy", msg)
	req := session.NewRequest(&root, pin, kf, session.NewNonce())
	if got := session.Status(req, &cfg.Root, cfg.Keyring, cfg.PolicyKey, cfg.Pinned, now); got != session.StatusAttested {
		t.Fatalf("Status = %s; the case needs material Status attests", got)
	}
	body, err := req.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	a := s.ServeHandshake(body, rulesPeer(t, "shop"))
	r := opened(t, a)
	if r.Status != session.StatusUnsafe || len(r.Disabled) != 1 || r.Disabled[0] != "POST /refund" {
		t.Fatalf("the reply is %s disabling %q; want unsafe disabling POST /refund", r.Status, r.Disabled)
	}
	if got := session.CheckReply(a.Body, req, cfg.PolicyKey, "psp", now, session.Requirement{}); got != session.Unsafe {
		t.Fatalf("CheckReply = %s, want %s", got, session.Unsafe)
	}
	call := InboundRequest{Method: "POST", Target: "/charge", Session: r.Sess}
	pa, err := s.Accept(t.Context(), call, rulesPeer(t, "shop"))
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if pa.Refusal != nil || pa.Attested || pa.Result != nil {
		t.Fatalf("a call in the unsafe session is %+v; want served unsafe, unverified", pa)
	}
}

// TestFailedHandshakesChangeNoSession: a handshake that opens no session leaves every session as it was,
// an expired one included.
func TestFailedHandshakesChangeNoSession(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, pspConfig(t, &now, 1, 60000))
	shop := vectors.RulesHandshakeBody(t, "shop")
	peer := rulesPeer(t, "shop")
	opened(t, s.ServeHandshake(shop, peer))
	now += 60000 // the session has expired, but is still held
	before := snapshot(s)
	if len(before.byID) != 1 {
		t.Fatalf("the sessions hold %v", before)
	}
	noIssuer := *peer
	noIssuer.Issuer = ""
	noName := *peer
	noName.Peer.Svc = ""
	for _, tc := range []struct {
		name string
		body []byte
		peer *PeerCert
		code string
	}{
		{"no peer", shop, nil, "NO_SESSION"},
		{"no issuer", shop, &noIssuer, "NO_SESSION"},
		{"no service", shop, &noName, "NO_SESSION"},
		{"over the limit", requestOfLength(t, 262145), peer, "INVALID_PARAMS"},
		{"not a request", []byte("[]"), peer, "INVALID_PARAMS"},
		{"a short nonce", vectors.RulesHandshakeBody(t, "short-nonce"), peer, "NO_SESSION"},
		{"a root sig that is not canonical base64url", ruleHandshakeBody(t,
			"a client root sig that is not canonical base64url"), peer, "NO_SESSION"},
		{"a clientPolicyKey with no suite", ruleHandshakeBody(t, "a clientPolicyKey that is a malformed key text"),
			peer, "INVALID_PARAMS"},
		{"a clientKeyring value with no suite", ruleHandshakeBody(t,
			"a clientKeyring value that is a malformed key text"), peer, "INVALID_PARAMS"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := s.ServeHandshake(tc.body, tc.peer)
			if a.Status != 400 || string(a.Body) != `{"error":"`+tc.code+`"}` {
				t.Fatalf("answered %d %s, want 400 %s", a.Status, a.Body, tc.code)
			}
			if after := snapshot(s); !after.equal(before) {
				t.Fatalf("the sessions changed from %v to %v", before, after)
			}
		})
	}
}

// TestHandshakesSweepEveryPeersExpiredSessions: a handshake that opens a session first drops every expired
// session, another peer's included, and counts the cap per peer: another peer's sessions never count
// against it.
func TestHandshakesSweepEveryPeersExpiredSessions(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, pspConfig(t, &now, 2, 60000))
	body := vectors.RulesHandshakeBody(t, "shop")
	shop, clinic := rulesPeer(t, "shop"), rulesPeer(t, "clinic")
	shopKey := shop.Issuer + "|" + shop.Peer.Svc
	clinicKey := clinic.Issuer + "|" + clinic.Peer.Svc
	if shopKey == clinicKey {
		t.Fatal("the case needs two peers")
	}
	opened(t, s.ServeHandshake(body, shop))
	now += 60000 // shop's session has expired
	c1 := opened(t, s.ServeHandshake(body, clinic)).Sess
	c2 := opened(t, s.ServeHandshake(body, clinic)).Sess
	got := snapshot(s)
	if want := map[string][]string{clinicKey: {c1, c2}}; !maps.EqualFunc(got.byPeer, want, slices.Equal[[]string]) ||
		len(got.byID) != 2 {
		t.Fatalf("after clinic's handshakes the sessions hold %v; want only clinic's %v", got, want)
	}
	s1 := opened(t, s.ServeHandshake(body, shop)).Sess
	got = snapshot(s)
	want := map[string][]string{clinicKey: {c1, c2}, shopKey: {s1}}
	if !maps.EqualFunc(got.byPeer, want, slices.Equal[[]string]) || len(got.byID) != 3 {
		t.Fatalf("after shop's handshake the sessions hold %v; want %v", got, want)
	}
}

// TestAddRefusesAnIdInUse: a session whose id is already in use, which would take a repeated server
// nonce, is refused, and every session is left as it was, an expired one included.
func TestAddRefusesAnIdInUse(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, pspConfig(t, &now, 16, 60000))
	shop := peerKey{issuer: "CN=shop CA", svc: "payment"}
	if !s.add(&sessionEntry{id: "a", peer: shop}) {
		t.Fatal("add refuses a new id")
	}
	now += 1000
	if !s.add(&sessionEntry{id: "b", peer: shop}) {
		t.Fatal("add refuses a new id")
	}
	now += 59500 // a has expired, b has not
	before := snapshot(s)
	if s.add(&sessionEntry{id: "b", peer: peerKey{issuer: "CN=other CA", svc: "payment"}}) {
		t.Fatal("add takes an id already in use")
	}
	if after := snapshot(s); !after.equal(before) {
		t.Fatalf("the sessions changed from %v to %v", before, after)
	}
}

// TestSessionsMatchNoPeerWithoutAnIssuerOrAName: a call whose certificate has no issuer, or names no
// service, matches no session, even under the other half of the peer that opened it.
func TestSessionsMatchNoPeerWithoutAnIssuerOrAName(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, pspConfig(t, &now, 16, 60000))
	peer := rulesPeer(t, "shop")
	id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
	noIssuer := *peer
	noIssuer.Issuer = ""
	noName := *peer
	noName.Peer.Svc = ""
	for _, p := range []*PeerCert{&noIssuer, &noName, nil} {
		a, err := s.Accept(t.Context(), InboundRequest{Method: "POST", Target: "/charge", Session: id}, p)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		if a.Refusal == nil || a.Refusal.Status != 403 || string(a.Refusal.Body) != `{"reason":"SESSION_UNKNOWN"}` {
			t.Fatalf("the call as %+v is %+v; want 403 SESSION_UNKNOWN", p, a)
		}
	}
	// A blank header is no header: the call is served unsafe.
	a, err := s.Accept(t.Context(), InboundRequest{Method: "POST", Target: "/charge", Session: " \t"}, peer)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if a.Refusal != nil || a.Attested || a.Result != nil {
		t.Fatalf("a call with a blank session header is %+v; want served unsafe", a)
	}
	// The session is still the opener's.
	a, err = s.Accept(t.Context(), InboundRequest{Method: "POST", Target: "/charge", Session: " " + id + "\t"}, peer)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if a.Refusal == nil || string(a.Refusal.Body) != `{"reason":"CHAIN_MISSING"}` || a.Result == nil ||
		a.Result.Reason != reason.ChainMissing {
		t.Fatalf("a call with no chain in the opener's session is %+v; want 403 CHAIN_MISSING with its result", a)
	}
	// The verifier was given the certificate's peer, whom its result then names.
	if a.Result.SuspectSvc != peer.Peer.Svc || a.Result.SuspectInst != peer.Peer.Inst {
		t.Fatalf("the result names %s@%s, want the peer %s@%s", a.Result.SuspectSvc, a.Result.SuspectInst,
			peer.Peer.Svc, peer.Peer.Inst)
	}
}

// boundaryCall returns a POST /charge in session id, with one boundary stamp signed at ts by payment for
// psp, binding the call and attaching the empty block, with no blocks header and no proof.
func boundaryCall(t *testing.T, id string, ts int64) InboundRequest {
	t.Helper()
	return boundaryCallCarrying(t, id, ts, stamp.EmptyBlock, false)
}

// boundaryCallCarrying returns boundaryCall's call with its stamp committing to block, and, where sent, the
// blocks header holding it and shop's proof of the route payment/psp, so that the call can verify.
func boundaryCallCarrying(t *testing.T, id string, ts int64, block stamp.Block, sent bool) InboundRequest {
	t.Helper()
	body := []byte("{}")
	bind, err := wire.Bind("POST", "/charge", body)
	if err != nil {
		t.Fatalf("Bind: %v", err)
	}
	key, _ := vectorkey.Rules(t, "payment")
	// The stamp commits to the proof the call carries: shop's proof of payment/psp where it is sent, and none
	// where the call goes with no proof.
	var commitment string
	if sent {
		p, err := policy.ReadProof(shopProof(t, "payment/psp"))
		if err != nil {
			t.Fatalf("ReadProof: %v", err)
		}
		if commitment, err = policy.CommitProof(&p); err != nil {
			t.Fatalf("CommitProof: %v", err)
		}
	}
	st, err := stamp.Sign(stamp.Stamp{
		Svc: "payment", Inst: "pay-1", RID: "rid-1", TS: ts, Sess: id, Rcv: "psp", Bind: bind, Ext: block.Commit(),
		Proof: commitment,
	}, key)
	if err != nil {
		t.Fatalf("stamp.Sign: %v", err)
	}
	chain, err := wire.EncodeChain(stamp.Chain{st})
	if err != nil {
		t.Fatalf("EncodeChain: %v", err)
	}
	req := InboundRequest{Method: "POST", Target: "/charge", Chain: chain, Session: id, Body: body}
	if sent {
		if req.Extensions, err = wire.EncodeBlocks(stamp.Blocks{block}); err != nil {
			t.Fatalf("EncodeBlocks: %v", err)
		}
		req.Proof = shopProof(t, "payment/psp")
	}
	return req
}

// shopProof returns the X-Path-Proof value of the rules' shop material's proof of route.
func shopProof(t *testing.T, route string) string {
	t.Helper()
	for _, p := range vectors.RulesMaterial(t, "shop").Proofs {
		if p.Route != route {
			continue
		}
		v, err := json.ReadFile(p.Text)
		if err != nil {
			t.Fatalf("the proof of %s: %v", route, err)
		}
		b, err := json.Wire(v)
		if err != nil {
			t.Fatalf("the proof of %s has no canonical text: %v", route, err)
		}
		proof, err := policy.ParseProof(b)
		if err != nil {
			t.Fatalf("ParseProof: %v", err)
		}
		tok, err := proof.Token()
		if err != nil {
			t.Fatalf("Token: %v", err)
		}
		return tok
	}
	t.Fatalf("shop holds no proof of %s", route)
	return ""
}

// actingOnInfluence returns cfg with settings that act on influence.
func actingOnInfluence(t *testing.T, cfg SessionsConfig) SessionsConfig {
	t.Helper()
	ext, err := verify.NewExtensions([]string{"influence"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Extensions = ext
	return cfg
}

// influenceBlock returns a block naming influence with items, each the canonical text of one value.
func influenceBlock(t *testing.T, items ...string) stamp.Block {
	t.Helper()
	b, err := stamp.NewBlock(map[string][]string{"influence": items}, nil)
	if err != nil {
		t.Fatalf("NewBlock: %v", err)
	}
	return b
}

// TestThePartnersReplyListsWhatItActsOn: every reply, attested or unsafe, lists the names the partner's settings
// act on, sorted, and none for the zero settings.
func TestThePartnersReplyListsWhatItActsOn(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 16, 60000)
	none := opened(t, newSessions(t, cfg).ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), rulesPeer(t, "shop")))
	if len(none.Extensions) != 0 {
		t.Fatalf("the reply of a partner acting on nothing lists %q", none.Extensions)
	}
	ext, err := verify.NewExtensions([]string{"influence", "example"})
	if err != nil {
		t.Fatal(err)
	}
	cfg.Extensions = ext
	attested := opened(t, newSessions(t, cfg).ServeHandshake(vectors.RulesHandshakeBody(t, "shop"),
		rulesPeer(t, "shop")))
	cfg.Pinned = []string{policyPin(t, "stranger-policy")}
	unsafe := opened(t, newSessions(t, cfg).ServeHandshake(vectors.RulesHandshakeBody(t, "shop"),
		rulesPeer(t, "shop")))
	want := []string{"example", "influence"}
	if attested.Status != session.StatusAttested || !slices.Equal(attested.Extensions, want) {
		t.Fatalf("the attested reply lists %q, status %s; want %q", attested.Extensions, attested.Status, want)
	}
	if unsafe.Status != session.StatusUnsafe || !slices.Equal(unsafe.Extensions, want) {
		t.Fatalf("the unsafe reply lists %q, status %s; want %q", unsafe.Extensions, unsafe.Status, want)
	}
}

// TestAnAttestedCallHandsOverTheBoundaryBlock: a call that verifies in an attested session carries its boundary
// chain and block on, and hands the partner the block's items, verified.
func TestAnAttestedCallHandsOverTheBoundaryBlock(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, actingOnInfluence(t, pspConfig(t, &now, 16, 60000)))
	peer := rulesPeer(t, "shop")
	id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
	item := `{"cls":"public","h":"h-1","src":"http:catalogue"}`
	block := influenceBlock(t, item)
	a, err := s.Accept(t.Context(), boundaryCallCarrying(t, id, now, block, true), peer)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if a.Refusal != nil || !a.Attested {
		t.Fatalf("the call is %+v, want Attested", a)
	}
	if len(a.Inbound.Chain) != 1 || a.Inbound.Chain[0].Rcv != "psp" || len(a.Inbound.Blocks) != 1 ||
		a.Inbound.Blocks[0].Commit() != block.Commit() {
		t.Fatalf("Inbound = %+v, want the boundary stamp and its block", a.Inbound)
	}
	if a.HandOver == nil || !a.HandOver.Verified() {
		t.Fatalf("HandOver = %+v, want a verified hand-over", a.HandOver)
	}
	under, ok := a.HandOver.Under("influence")
	want := []verify.StampItems{{Svc: "payment", Named: true, Items: []string{item}}}
	if !ok || len(under) != 1 || under[0].Svc != want[0].Svc || !under[0].Named ||
		!slices.Equal(under[0].Items, want[0].Items) {
		t.Fatalf("Under(influence) = %+v, %v; want %+v", under, ok, want)
	}
}

// TestAnUnsafeCallHandsOverNothingWhateverItCarries: in an unsafe session, and with no session header, a partner
// acting on influence reads neither the chain nor the blocks, so blocks that do not decode and an item that does
// not read are served, with nothing carried and nothing handed on.
func TestAnUnsafeCallHandsOverNothingWhateverItCarries(t *testing.T) {
	now := int64(vectorNow)
	cfg := actingOnInfluence(t, pspConfig(t, &now, 16, 60000))
	cfg.Pinned = []string{policyPin(t, "stranger-policy")}
	s := newSessions(t, cfg)
	peer := rulesPeer(t, "shop")
	id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
	unread := boundaryCallCarrying(t, id, now, influenceBlock(t, `{"x":1}`), true)
	undecoded := boundaryCall(t, id, now)
	undecoded.Extensions = "not a token"
	noHeader := unread
	noHeader.Session = ""
	for name, req := range map[string]InboundRequest{
		"an item that does not read": unread, "blocks that do not decode": undecoded, "no session header": noHeader,
	} {
		a, err := s.Accept(t.Context(), req, peer)
		if err != nil {
			t.Fatalf("%s: Accept: %v", name, err)
		}
		if a.Refusal != nil || a.Attested || a.Inbound.Chain != nil || a.Inbound.Blocks != nil || a.HandOver != nil ||
			a.Result != nil {
			t.Errorf("%s: the call is %+v; want served unsafe, nothing carried or handed on", name, a)
		}
	}
}

// TestAnUnreadItemAtAPartnerActingOnInfluenceIsFourHundred: in an attested session, a call whose boundary block
// holds an item that does not read as an entry is refused 400 INFLUENCE_MISMATCH at a partner acting on
// influence, and served at one that does not, which reads no item.
func TestAnUnreadItemAtAPartnerActingOnInfluenceIsFourHundred(t *testing.T) {
	block := influenceBlock(t, `{"x":1}`)
	for _, acts := range []bool{true, false} {
		now := int64(vectorNow)
		cfg := pspConfig(t, &now, 16, 60000)
		if acts {
			cfg = actingOnInfluence(t, cfg)
		}
		s := newSessions(t, cfg)
		peer := rulesPeer(t, "shop")
		id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
		a, err := s.Accept(t.Context(), boundaryCallCarrying(t, id, now, block, true), peer)
		if err != nil {
			t.Fatalf("Accept: %v", err)
		}
		if acts {
			if a.Refusal == nil || a.Refusal.Status != 400 || string(a.Refusal.Body) != `{"reason":"INFLUENCE_MISMATCH"}` ||
				a.Attested || a.HandOver != nil || a.Inbound.Chain != nil {
				t.Errorf("acting on influence: the call is %+v; want 400 INFLUENCE_MISMATCH", a)
			}
			continue
		}
		if a.Refusal != nil || !a.Attested || len(a.HandOver.Names()) != 0 {
			t.Errorf("acting on nothing: the call is %+v; want Attested, nothing handed on", a)
		}
	}
}

// attestedCall returns what a fresh partner with cfg decides for one call from shop, in an attested session,
// whose boundary stamp commits to block and carries it: a fresh partner and nonce cache each time, since every
// such call has one nonce key.
func attestedCall(t *testing.T, cfg SessionsConfig, block stamp.Block) PartnerAccepted {
	t.Helper()
	cfg.Nonces = verify.NewMemoryNonceCache(15000)
	s := newSessions(t, cfg)
	peer := rulesPeer(t, "shop")
	id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
	a, err := s.Accept(t.Context(), boundaryCallCarrying(t, id, vectorNow, block, true), peer)
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if a.Refusal != nil {
		t.Fatalf("the call is refused %d %s, want Attested", a.Refusal.Status, a.Refusal.Body)
	}
	if !a.Attested {
		t.Fatalf("the call is %+v, want Attested", a)
	}
	return a
}

// wantPartnerWrite fails t unless p's guarded public write to owner, having read read, is want.
func wantPartnerWrite(t *testing.T, p PartnerAccepted, read []influence.Entry, owner string, want reason.Code) {
	t.Helper()
	if got := p.PublicWrite(read, owner); got != want {
		t.Errorf("PublicWrite(%v, %q) = %s, want %s", read, owner, got, want)
	}
}

// wantPartnerRecord fails t unless whether a trusted record may be written from p, having read read, is want.
func wantPartnerRecord(t *testing.T, p PartnerAccepted, read []influence.Entry, want bool) {
	t.Helper()
	if got := p.TrustedRecord(read); got != want {
		t.Errorf("TrustedRecord(%v) = %v, want %v", read, got, want)
	}
}

// The entries a partner's handler reads in these tests: a third-party ticket, and private data by owner.
var partnerThirdParty = influence.Entry{Class: influence.ThirdParty, Src: "ticket:t-1", H: "h-ticket", CID: "c-1",
	HasCID: true}

func partnerPrivate(owner string) influence.Entry {
	return influence.Entry{Class: influence.Private, Src: "http:cards", H: "h-" + owner, Owner: owner}
}

// TestAPartnerDecidesOverTheBoundaryBlock: a partner acting on influence reads the one boundary stamp. Blinded
// third-party content beside alice's private data denies a write to bob and allows one to alice, and bars a
// trusted record; a boundary block that names nothing denies every write and bars the record, whatever was read,
// where the same call naming influence with nothing is allowed both. A partner not acting on influence is denied
// both for that call.
func TestAPartnerDecidesOverTheBoundaryBlock(t *testing.T) {
	now := int64(vectorNow)
	base := pspConfig(t, &now, 16, 60000)
	acting := actingOnInfluence(t, base)

	blinded := attestedCall(t, acting, influenceBlock(t,
		`{"cls":"private","h":"h-sent-1","owner":"alice","src":"boundary:payment"}`,
		`{"cls":"third-party","h":"h-sent-2","src":"boundary:payment"}`))
	wantPartnerWrite(t, blinded, nil, "bob", reason.InfluenceDenied)
	wantPartnerWrite(t, blinded, nil, "", reason.InfluenceDenied)
	wantPartnerWrite(t, blinded, nil, "alice", reason.OK)
	wantPartnerRecord(t, blinded, nil, false)

	silent := attestedCall(t, acting, stamp.EmptyBlock)
	wantPartnerWrite(t, silent, nil, "bob", reason.InfluenceDenied)
	wantPartnerWrite(t, silent, []influence.Entry{partnerPrivate("bob")}, "bob", reason.InfluenceDenied)
	wantPartnerRecord(t, silent, nil, false)

	named := attestedCall(t, acting, influenceBlock(t))
	wantPartnerWrite(t, named, nil, "bob", reason.OK)
	wantPartnerWrite(t, named, []influence.Entry{partnerThirdParty, partnerPrivate("alice")}, "bob",
		reason.InfluenceDenied)
	wantPartnerRecord(t, named, nil, true)
	wantPartnerRecord(t, named, []influence.Entry{partnerThirdParty}, false)

	notActing := attestedCall(t, base, influenceBlock(t))
	wantPartnerWrite(t, notActing, nil, "bob", reason.InfluenceDenied)
	wantPartnerRecord(t, notActing, nil, false)
}

// TestAnUnsafePartnerCallDecidesOnWhatWasAdded: in an unsafe session, and with no session header, nothing is
// handed on, so a guarded write is decided on what the handler read alone, the every-stamp rule having no stamp
// to read, whatever block the call carries; no trusted record is written. A partner keeps its public writes from
// unsafe calls by switching them off (UnsafeEndpoints).
func TestAnUnsafePartnerCallDecidesOnWhatWasAdded(t *testing.T) {
	now := int64(vectorNow)
	cfg := actingOnInfluence(t, pspConfig(t, &now, 16, 60000))
	cfg.Pinned = []string{policyPin(t, "stranger-policy")}
	s := newSessions(t, cfg)
	peer := rulesPeer(t, "shop")
	id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
	carried := influenceBlock(t, `{"cls":"private","h":"h-sent-1","owner":"alice","src":"boundary:payment"}`,
		`{"cls":"third-party","h":"h-sent-2","src":"boundary:payment"}`)
	unsafe := boundaryCallCarrying(t, id, now, carried, true)
	noHeader := unsafe
	noHeader.Session = ""
	for name, req := range map[string]InboundRequest{"an unsafe session": unsafe, "no session header": noHeader} {
		t.Run(name, func(t *testing.T) {
			a, err := s.Accept(t.Context(), req, peer)
			if err != nil {
				t.Fatalf("Accept: %v", err)
			}
			if a.Refusal != nil || a.Attested || a.HandOver != nil {
				t.Fatalf("the call is %+v; want served unsafe, nothing handed on", a)
			}
			wantPartnerWrite(t, a, nil, "bob", reason.OK)
			wantPartnerWrite(t, a, []influence.Entry{partnerThirdParty, partnerPrivate("alice")}, "bob",
				reason.InfluenceDenied)
			wantPartnerWrite(t, a, []influence.Entry{partnerThirdParty, partnerPrivate("bob")}, "bob", reason.OK)
			wantPartnerRecord(t, a, nil, false)
		})
	}
}

// TestARefusedCallIsDeniedEveryWrite: a call Accept refused is not served, so no guarded write and no trusted
// record is allowed from it.
func TestARefusedCallIsDeniedEveryWrite(t *testing.T) {
	now := int64(vectorNow)
	s := newSessions(t, actingOnInfluence(t, pspConfig(t, &now, 16, 60000)))
	a, err := s.Accept(t.Context(), boundaryCallCarrying(t, "bm8tc3VjaC1zZXNzaW9u", now, influenceBlock(t), true),
		rulesPeer(t, "shop"))
	if err != nil {
		t.Fatalf("Accept: %v", err)
	}
	if a.Refusal == nil || string(a.Refusal.Body) != `{"reason":"SESSION_UNKNOWN"}` {
		t.Fatalf("the call is %+v, want refused SESSION_UNKNOWN", a)
	}
	wantPartnerWrite(t, a, nil, "bob", reason.InfluenceDenied)
	wantPartnerRecord(t, a, nil, false)
}

// failingCache is a nonce cache whose store is down.
type failingCache struct{}

var errStoreDown = errors.New("the store is down")

func (failingCache) SeenBefore(context.Context, string, int64) (bool, error) {
	return false, errStoreDown
}
func (failingCache) TTL() int64 { return 15000 }

// TestAcceptReturnsTheNonceCacheError: a nonce cache that cannot answer is Accept's error, with the zero
// PartnerAccepted, never a verdict.
func TestAcceptReturnsTheNonceCacheError(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 16, 60000)
	cfg.Nonces = failingCache{}
	s := newSessions(t, cfg)
	peer := rulesPeer(t, "shop")
	id := opened(t, s.ServeHandshake(vectors.RulesHandshakeBody(t, "shop"), peer)).Sess
	a, err := s.Accept(t.Context(), boundaryCall(t, id, now), peer)
	if !errors.Is(err, errStoreDown) {
		t.Fatalf("Accept = %v, want the cache's error", err)
	}
	if a.Refusal != nil || a.Attested || a.Inbound.Chain != nil || a.Inbound.Blocks != nil || a.HandOver != nil ||
		a.Result != nil {
		t.Fatalf("Accept returns %+v with its error, want the zero PartnerAccepted", a)
	}
}

// TestIdleExpiryIsExact: a session expires once now - lastUsed >= idle, computed exactly: a difference
// too large for an int64 is past every idle period, and one too small is within each.
func TestIdleExpiryIsExact(t *testing.T) {
	for _, tc := range []struct {
		now, last, idle int64
		want            bool
	}{
		{1000, 0, 1000, true},
		{999, 0, 1000, false},
		{0, 1000, 1, false},
		{math.MaxInt64, math.MinInt64, math.MaxInt64, true},
		{math.MinInt64, math.MaxInt64, 1, false},
		{math.MaxInt64, -1, math.MaxInt64, true},
		{math.MinInt64, 1, 1, false},
	} {
		if got := idleExpired(tc.now, tc.last, tc.idle); got != tc.want {
			t.Errorf("idleExpired(%d, %d, %d) = %v, want %v", tc.now, tc.last, tc.idle, got, tc.want)
		}
	}
}

// TestPinnedClientKeysAreRefusedOrKeptByWhatTheyHold holds NewSessions to its rule for each pinned client policy
// key. Each configuration is the good one with one more pin, so each refusal is for that pin alone: text that is
// not a key text is refused, a key text in the suite ed25519 whose bytes are not a public key is refused, a
// private key's text among them, and no refusal quotes the pin; a key text in a suite the SDK does not implement
// is kept, and UnusablePinned gives its place.
func TestPinnedClientKeysAreRefusedOrKeptByWhatTheyHold(t *testing.T) {
	now := int64(vectorNow)
	good := pspConfig(t, &now, 16, 60000)
	shop := good.Pinned[0]
	if s := newSessions(t, good); len(s.UnusablePinned()) != 0 {
		t.Fatalf("the good configuration's pins are unusable at %v", s.UnusablePinned())
	}
	private, _ := vectors.RulesKey(t, "shop-policy")
	for _, tc := range []struct {
		name, pin, want string
	}{
		{"a key with no suite, as an earlier wire version wrote it", vectorkey.Bare(t, shop), "not a key text"},
		{"words", "some words here", "not a key text"},
		{"an empty pin", "", "not a key text"},
		{"a pin with a line feed after it", shop + "\n", "not a key text"},
		{"ed25519 bytes one short of a key", shop[:len(shop)-2] + "g", "not a public key"},
		{"ed25519.AAAA", "ed25519.AAAA", "not a public key"},
		{"a private key's text", private, "not a public key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := good
			cfg.Pinned = []string{shop, tc.pin}
			s, err := NewSessions(cfg)
			if err == nil || s != nil {
				t.Fatalf("NewSessions = %v, %v; want a refusal", s, err)
			}
			if !strings.Contains(err.Error(), "SessionsConfig.Pinned[1]") || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("the refusal %q does not name the pin's place and say %q", err, tc.want)
			}
			for _, secret := range []string{vectorkey.Bare(t, shop), vectorkey.Bare(t, private), "MC4CAQAw", "MCow"} {
				if strings.Contains(err.Error(), secret) {
					t.Fatalf("the refusal quotes a key: %q", err)
				}
			}
			if len(tc.pin) > 8 && strings.Contains(err.Error(), tc.pin) {
				t.Fatalf("the refusal quotes the pin: %q", err)
			}
		})
	}

	// A pin in a suite the SDK does not implement is kept, wherever it sits, and found by its place. Nothing
	// verifies under it: the shop's own handshake, whose request names the shop's ed25519 key, is attested by
	// that key's pin and by no other.
	unknown := vectorkey.Relabel(t, shop, "mldsa44")
	cfg := good
	cfg.Pinned = []string{unknown, shop, "ed25519-mldsa44.AAAA"}
	s := newSessions(t, cfg)
	if got := s.UnusablePinned(); !slices.Equal(got, []int{0, 2}) {
		t.Fatalf("UnusablePinned = %v, want [0 2]", got)
	}
	got := s.UnusablePinned()
	got[0] = 99
	if again := s.UnusablePinned(); !slices.Equal(again, []int{0, 2}) {
		t.Fatalf("UnusablePinned hands out its own slice: %v", again)
	}
	body := vectors.RulesHandshakeBody(t, "shop")
	if r := opened(t, s.ServeHandshake(body, rulesPeer(t, "shop"))); r.Status != session.StatusAttested {
		t.Fatalf("beside pins the SDK cannot use, the shop's session is %s, want attested", r.Status)
	}
	cfg.Pinned = []string{unknown}
	only := newSessions(t, cfg)
	if r := opened(t, only.ServeHandshake(body, rulesPeer(t, "shop"))); r.Status != session.StatusUnsafe {
		t.Fatalf("under only the relabelled pin, the shop's session is %s, want unsafe", r.Status)
	}
	// The two requests that name the relabelled key itself, the root and keyring signed by the shop's policy key
	// over the bytes naming ed25519 and over those naming mldsa44, open unsafe too: nothing verifies under it.
	for _, name := range []string{"relabelled-pin", "relabelled-pin-own-line"} {
		a := only.ServeHandshake(vectors.RulesHandshakeBody(t, name), rulesPeer(t, "shop"))
		if r := opened(t, a); r.Status != session.StatusUnsafe {
			t.Errorf("the request %s opens a session that is %s, want unsafe", name, r.Status)
		}
	}
}

// TestTheEntryKeyIsTheKeyringsAndTheCertificates refuses, at construction, a partner whose entry key is not the
// key its keyring holds for its entry service, or whose reply certificate is for another service or key: each
// would sign replies no client accepts. Each configuration is the good one with one thing changed, and no
// refusal quotes a key.
func TestTheEntryKeyIsTheKeyringsAndTheCertificates(t *testing.T) {
	now := int64(vectorNow)
	good := pspConfig(t, &now, 16, 60000)
	newSessions(t, good)
	other, _ := vectorkey.Rules(t, "payment")
	entryText := good.Keyring.Services[good.Entry]
	for _, tc := range []struct {
		name, want string
		edit       func(*SessionsConfig)
	}{
		{"another service's key as the entry key", "SessionsConfig.EntryKey is not the key",
			func(c *SessionsConfig) { c.EntryKey = other }},
		{"an entry service the keyring does not hold", "holds no key for SessionsConfig.Entry",
			func(c *SessionsConfig) { c.Entry = "elsewhere" }},
		{"a certificate for another service", "SessionsConfig.ReplyCert is not for SessionsConfig.Entry",
			func(c *SessionsConfig) { c.ReplyCert.Svc = "payment" }},
		{"a certificate for another key", "SessionsConfig.ReplyCert is for another key",
			func(c *SessionsConfig) { c.ReplyCert.Key = other.Public().Text() }},
		// The same bytes under another suite's name are another key: keys are compared as text.
		{"a certificate for the entry key's bytes under another suite", "SessionsConfig.ReplyCert is for another key",
			func(c *SessionsConfig) { c.ReplyCert.Key = vectorkey.Relabel(t, entryText, "mldsa44") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := good
			tc.edit(&cfg)
			s, err := NewSessions(cfg)
			if err == nil || s != nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("NewSessions = %v, %v; want a refusal saying %q", s, err, tc.want)
			}
			if strings.Contains(err.Error(), "MCow") || strings.Contains(err.Error(), "MC4CAQAw") {
				t.Fatalf("the refusal quotes a key: %v", err)
			}
		})
	}
}

// TestNoPrintOfSessionsWritesTheEntryKey prints a partner's sessions, which hold the entry service's private key
// in an unexported field, by every verb and through both of log/slog's handlers: nothing written holds the key's
// text without its suite, or its seed's bytes in decimal, hex or base64.
func TestNoPrintOfSessionsWritesTheEntryKey(t *testing.T) {
	now := int64(vectorNow)
	cfg := pspConfig(t, &now, 16, 60000)
	s := newSessions(t, cfg)
	text := cfg.EntryKey.Text()
	pkcs8, err := b64.Decode(vectorkey.Bare(t, text))
	if err != nil {
		t.Fatal(err)
	}
	seed := pkcs8[16:]
	leak := func(out string) string {
		if strings.Contains(out, vectorkey.Bare(t, text)) {
			return "the key text"
		}
		for _, verb := range []string{"%v", "%d", "%x", "%X", "% x", "%b", "%o", "%q", "%s"} {
			if needle := strings.Trim(fmt.Sprintf(verb, seed[:8]), "[]"); len(needle) >= 8 && strings.Contains(out, needle) {
				return "the seed as " + verb + " writes bytes"
			}
		}
		if strings.Contains(out, b64.Encode(seed[:9])) || strings.Contains(out, base64.StdEncoding.EncodeToString(seed[:9])) {
			return "the seed in base64"
		}
		return ""
	}
	if leak(fmt.Sprint(seed)) == "" || leak(text) == "" {
		t.Fatal("the leak check does not find the seed printed as bytes, or the key text")
	}
	holders := map[string]any{"the sessions": s, "a holder": struct{ s *Sessions }{s}, "the configuration": cfg, "its pointer": &cfg}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%c", "%U", "%p"} {
		for name, v := range holders {
			if how := leak(fmt.Sprintf(verb, v)); how != "" {
				t.Errorf("%s of %s writes %s", verb, name, how)
			}
		}
	}
	for name, make := range map[string]func(*bytes.Buffer) slog.Handler{
		"slog's text handler": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"slog's JSON handler": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var logged bytes.Buffer
		slog.New(make(&logged)).Info("sessions", "sessions", s, "config", cfg)
		if how := leak(logged.String()); how != "" {
			t.Errorf("%s writes %s", name, how)
		}
	}
}
