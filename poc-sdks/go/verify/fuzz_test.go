// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package verify_test

import (
	"slices"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// live are the codes a live verifier gives.
var live = []reason.Code{
	reason.OK, reason.ChainMissing, reason.BadOrigin, reason.BadSignature, reason.BrokenLink, reason.Expired,
	reason.RIDMismatch, reason.BindingMismatch, reason.ProofMismatch, reason.Replay, reason.PathNotAllowed,
	reason.SessionUnknown,
	reason.ExtensionMismatch, reason.ExtensionNotAllowed, reason.ExtensionRequired, reason.PeerMismatch,
	reason.PolicyExpired,
}

// FuzzVerify verifies any chain, blocks and proof tokens, the blocks token present or absent, against a
// verifier that holds every key of v5.json's verify cases and the mesh policy, so that the "http hops ok" seed
// verifies. It never panics or fails, gives a live code other than POLICY_EXPIRED or PEER_MISMATCH (there is no
// peer), and hands over items exactly when it is OK. The input is a call with no peer, so it names its last signer
// exactly when the result is OK or PATH_NOT_ALLOWED: check 12 is reached only with the proof, or the absence of
// one, that the last stamp committed to, and every other result, PROOF_MISMATCH among them, names no one.
func FuzzVerify(f *testing.F) {
	v5 := vectors.Load(f, "v5.json")
	mesh := v5.Get("policies").Get("mesh")
	proof := mesh.Get("proofTokens").Get("gateway/orders/payment").Str()
	v5.Get("verify").Each(func(_ string, c vectors.Node) {
		blocks, absent := "", c.Get("blocksToken").IsNull()
		if !absent {
			blocks = c.Get("blocksToken").Str()
		}
		f.Add(c.Get("chainToken").Str(), blocks, absent, proof)
	})
	root, err := b64.Decode(mesh.Get("root").Str())
	if err != nil {
		f.Fatal(err)
	}
	keyring := policy.Keyring{}
	for _, name := range []string{"session", "pi", "mcp-entry", "github-tools", "gateway", "orders"} {
		_, keyring[name] = vectorkey.Vector(f, name)
	}
	ext, err := verify.NewExtensions([]string{"example"})
	if err != nil {
		f.Fatal(err)
	}
	rootID := mesh.Get("rootId").Str()
	const now = 1767225600000
	f.Fuzz(func(t *testing.T, chain, blocks string, absent bool, proof string) {
		v := verify.New(verify.Config{
			Keyrings:       []verify.PinnedKeyring{{Keys: keyring, NotAfter: 4102444800000}},
			Roots:          []verify.PinnedRoot{{Root: root, RootID: rootID, NotAfter: 4102444800000}},
			PolicyNotAfter: 4102444800000,
			AllowedOrigins: []string{"session", "gateway", "mcp-entry"},
			Sess:           "sess-2",
			Nonces:         verify.NewMemoryNonceCache(verify.NonceTTLMs),
			Now:            func() int64 { return now },
			CallMaxAgeMs:   verify.CallMaxAgeMs,
			RunMaxAgeMs:    verify.RunMaxAgeMs,
			Extensions:     ext,
		})
		bind, key := "bind-orders-to-payment", `["rid-2","orders","payment","req"]`
		in := verify.Input{
			Chain:           &chain,
			ExpectedBind:    &bind,
			Proof:           &proof,
			Receiver:        "payment",
			ReceiverInRoute: true,
			NonceKey:        &key,
		}
		if !absent {
			in.Blocks = &blocks
		}
		r, err := v.Verify(t.Context(), in)
		if err != nil {
			t.Fatalf("Verify failed: %v", err)
		}
		if !slices.Contains(live, r.Reason) || r.Reason == reason.PolicyExpired || r.Reason == reason.PeerMismatch {
			t.Fatalf("Verify gave %q", r.Reason)
		}
		named := r.SuspectSvc != "" || r.SuspectInst != ""
		names := r.Reason == reason.OK || r.Reason == reason.PathNotAllowed
		if named && !names {
			t.Fatalf("a %s result names %q, %q", r.Reason, r.SuspectSvc, r.SuspectInst)
		}
		if names && r.SuspectSvc == "" {
			// The last stamp is signed under a key the keyring holds by name, so its svc is never empty.
			t.Fatalf("a %s result on a call names no one", r.Reason)
		}
		if (r.HandOver != nil) != r.OK() {
			t.Fatalf("a %s result has the hand-over %v", r.Reason, r.HandOver)
		}
	})
}
