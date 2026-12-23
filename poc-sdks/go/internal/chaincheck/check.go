// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package chaincheck

import (
	"math"
	"slices"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
)

// Root is a pinned root as check 12 uses it: the bytes of the root of an allowed routes' tree, and the
// rootId that labels the tree. Roots that share a rootId are renewals of one tree.
type Root struct {
	// Bytes is the root's bytes.
	Bytes []byte
	// RootID labels the tree.
	RootID string
}

// Current reports whether a member pinned until notAfter, in milliseconds since the Unix epoch, is
// current at at: its window is math.MaxInt64, which is no window, or an integer in [0, 2^53 - 1], and at
// is no later than it. A member under any other window is current at no time. A verifier judges its
// keyrings and roots with this once, at its own time, and hands only the current ones to the checks.
func Current(notAfter, at int64) bool {
	return (notAfter == math.MaxInt64 || 0 <= notAfter && notAfter <= json.MaxSafe) && at <= notAfter
}

// KeysFor returns the keys keyrings give svc, looked up by svc's own name in each, in the keyrings'
// order, each distinct key once: a key two keyrings share is tried once. Keys are compared as key text, so the
// same bytes under two suites are two keys. A key that cannot be used is among them: its service is known, and
// nothing verifies under it. It is empty when no keyring has a key under that name. The event responder looks
// its signers' keys up with it too.
func KeysFor(keyrings []policy.Keyring, svc string) []keys.Public {
	var out []keys.Public
	for _, keyring := range keyrings {
		if key, ok := keyring[svc]; ok && !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	return out
}

// Stamps runs checks 2 to 6 of verification.md's live order on c, a chain the reader has read, and answers
// with the first that fails:
//
//  2. BAD_ORIGIN, unless the origin's svc is one of origins;
//  3. for each stamp in order, BAD_SIGNATURE unless some keyring of keyrings, the current ones, holds a
//     key under its svc and its sig verifies, by the key's suite, under one of the keys they give it, then
//     BROKEN_LINK unless its prev is "" at the origin and the link to the stamp before it otherwise
//     ([stamp.PrevOf] of that stamp's sig);
//  4. only once every stamp has passed check 3, BINDING_MISMATCH unless each stamp's rcv addresses the next
//     stamp's svc, which is the svc itself or the svc, '#' and an operation name, and the last stamp's rcv is
//     receiver exactly;
//  5. RID_MISMATCH unless every stamp carries rid, or the origin's rid when rid is nil;
//  6. SESSION_UNKNOWN unless every stamp carries sess.
//
// It answers OK when all hold. Checking the receivers only after the signature loop means a forged chain
// is reported as forged, not as misdirected. An empty chain, which no reader returns, is CHAIN_MISSING.
func Stamps(
	c stamp.Chain, keyrings []policy.Keyring, origins []string, sess, receiver string, rid *string,
) reason.Code {
	if len(c) == 0 {
		return reason.ChainMissing
	}
	origin := c[0]

	// 2. The origin.
	if !slices.Contains(origins, origin.Svc) {
		return reason.BadOrigin
	}

	// 3. Signatures and links, stamp by stamp.
	for i, s := range c {
		if !signed(s, keyrings) {
			return reason.BadSignature
		}
		if !linked(c, i) {
			return reason.BrokenLink
		}
	}
	// 4. The receivers.
	for i, s := range c {
		if i+1 == len(c) {
			if s.Rcv != receiver {
				return reason.BindingMismatch
			}
		} else if !policy.AddressedTo(s.Rcv, c[i+1].Svc) {
			return reason.BindingMismatch
		}
	}

	// 5. The shared rid.
	want := origin.RID
	if rid != nil {
		want = *rid
	}
	for _, s := range c {
		if s.RID != want {
			return reason.RIDMismatch
		}
	}

	// 6. The session.
	for _, s := range c {
		if s.Sess != sess {
			return reason.SessionUnknown
		}
	}
	return reason.OK
}

// signed reports whether s's sig verifies under one of the keys keyrings give s's svc, looked up by its
// service's own name only. Any fault is false: no key, only keys that cannot be used, a sig of a length its
// key's suite does not give.
func signed(s stamp.Stamp, keyrings []policy.Keyring) bool {
	return slices.ContainsFunc(KeysFor(keyrings, s.Svc), s.VerifiesUnder)
}

// linked reports whether stamp i of c links to the one before it: its prev is "" at the origin, and otherwise
// stamp.PrevOf of the sig of stamp i-1. This is the one link check, for the live and the offline verifier.
func linked(c stamp.Chain, i int) bool {
	if i == 0 {
		return c[0].Prev == ""
	}
	want, err := stamp.PrevOf(c[i-1].Sig)
	return err == nil && c[i].Prev == want
}

// Binding runs check 8 alone: BINDING_MISMATCH unless last's bind, the last stamp's, is expectedBind; a nil
// expectedBind never matches. It answers OK when it holds.
func Binding(last stamp.Stamp, expectedBind *string) reason.Code {
	if expectedBind == nil || last.Bind != *expectedBind {
		return reason.BindingMismatch
	}
	return reason.OK
}

// Proof runs check 8b (verification.md, The live order): PROOF_MISMATCH unless the stamp whose rcv is the route's
// last node, the last stamp when inRoute and otherwise the one before it, has a proof equal to the commitment
// ([policy.CommitProof]) of the proof received, compared as text, which is "" when none was received. proofTok
// is the token received, nil for none; one that fails step 1 of the proof checks ([policy.ReadProof]) is no proof
// received, so it is PROOF_MISMATCH beside a stamp that commits and passes beside one that holds "". A chain with
// no such stamp, a response chain of one stamp, fails: no stamp signed for the proof.
//
// It answers with the proof as read, nil for none, and OK: the only proof check 12 then judges the route on
// ([Route]). Only that one stamp's proof is compared: an earlier stamp committed to the proof for a shorter
// route, which this verifier never sees. Both verifiers call it after check 8 and before check 9a, so before the
// peer is compared and before any nonce key is spent.
func Proof(c stamp.Chain, inRoute bool, proofTok *string) (*policy.Proof, reason.Code) {
	var received *policy.Proof
	if proofTok != nil {
		if p, err := policy.ReadProof(*proofTok); err == nil {
			received = &p
		}
	}
	committing := len(c) - 2
	if inRoute {
		committing = len(c) - 1
	}
	if committing < 0 {
		return nil, reason.ProofMismatch
	}
	commitment, err := policy.CommitProof(received)
	if err != nil || c[committing].Proof != commitment {
		return nil, reason.ProofMismatch
	}
	return received, reason.OK
}

// Match runs check 9a alone (verification.md, The live order): EXTENSION_MISMATCH unless the blocks read from
// tok, their token, as an array of blocks with one block per stamp of c, and each block's commitment is its
// stamp's ext, compared as text and never decoded. A nil tok, no token received, is one empty block per stamp;
// a token that reads as anything but an array of blocks, JSON null and an empty token among them, is refused,
// never taken for none. It answers with the blocks, one per stamp, and OK, or with no blocks and
// EXTENSION_MISMATCH. Both verifiers and a service serving a request it did not verify call it, so the rule is
// written once.
func Match(c stamp.Chain, tok *string) (stamp.Blocks, reason.Code) {
	bs := make(stamp.Blocks, len(c)) // each the zero Block, the empty block
	if tok != nil {
		read, err := stamp.ReadBlocks(*tok)
		if err != nil {
			return nil, reason.ExtensionMismatch
		}
		bs = read
	}
	if len(bs) != len(c) {
		return nil, reason.ExtensionMismatch
	}
	for i, b := range bs {
		if b.Commit() != c[i].Ext {
			return nil, reason.ExtensionMismatch
		}
	}
	return bs, reason.OK
}

// Blocks runs checks 9a, 9b, then 9c when live is true (verification.md, The live order), on c and the blocks
// token tok, and answers with the blocks and OK, or with no blocks and the first that fails:
//
//   - 9a: as Match;
//   - 9b: EXTENSION_NOT_ALLOWED unless every name in any block's items or requires is one carries holds;
//   - 9c: EXTENSION_REQUIRED unless every name in the last block's requires is one actsOn holds. Only the direct
//     caller's requires binds; offline, live is false, since a record does not hold the actsOn it was checked
//     against live.
//
// carries and actsOn are the service's extension settings, as predicates, since this package cannot name the
// verify package's type. 9a runs first, so every name 9b and 9c read is one its block's signer committed to.
func Blocks(c stamp.Chain, tok *string, carries, actsOn func(string) bool, live bool) (stamp.Blocks, reason.Code) {
	bs, code := Match(c, tok)
	if code != reason.OK {
		return nil, code
	}
	for _, b := range bs {
		if !all(b.Names(), carries) || !all(b.Requires(), carries) {
			return nil, reason.ExtensionNotAllowed
		}
	}
	if live && len(bs) > 0 && !all(bs[len(bs)-1].Requires(), actsOn) {
		return nil, reason.ExtensionRequired
	}
	return bs, reason.OK
}

// all reports whether every name in names is one holds.
func all(names []string, holds func(string) bool) bool {
	for _, n := range names {
		if !holds(n) {
			return false
		}
	}
	return true
}

// Route runs check 12: PATH_NOT_ALLOWED unless proof, the proof check 8b gave ([Proof]), nil for none, proves the
// route against one of roots, the current ones, whose RootID is the proof's rootId. Only those are tried: the
// proof's rootId selects the tree, a root and its renewals sharing one, and a proof relabelled with another
// tree's rootId is checked against that tree. The route is the chain's own ([stamp.RouteOf]): its first svc,
// then each rcv, with an operation a hop names part of the route. A call's route ends at its receiver, which is
// the last rcv, while with inRoute false a response's ends at its last signer. No proof, or any fault in the
// proof's salt or siblings, is not proven. It answers OK when the route is proven. It takes the proof check 8b
// accepted and no token, so the route is judged on exactly the proof, or the absence of one, that its stamp
// signed for.
func Route(c stamp.Chain, inRoute bool, proof *policy.Proof, roots []Root) reason.Code {
	if proof == nil {
		return reason.PathNotAllowed
	}
	route := stamp.RouteOf(c, inRoute)
	for _, root := range roots {
		if root.RootID == proof.RootID && proof.Verify(route, root.Bytes) {
			return reason.OK
		}
	}
	return reason.PathNotAllowed
}

// Suspect returns the party a result with no peer names (verification.md, Receivers, the peer and attribution):
// the last stamp's svc and inst for OK and for a call's PATH_NOT_ALLOWED, and no one, "" and "", for every other
// result. A call (inRoute) reaches check 12 only with exactly the proof, or the absence of one, that its last
// stamp committed to, so its last signer sent the unproven route. A response's last signer signed for no proof,
// so its unproven route names no one; nor does PROOF_MISMATCH, since whoever carried the request could have
// dropped or altered the proof. The live verifier with no peer and the offline verifier both name by this.
func Suspect(code reason.Code, inRoute bool, last stamp.Stamp) (svc, inst string) {
	if code == reason.OK || code == reason.PathNotAllowed && inRoute {
		return last.Svc, last.Inst
	}
	return "", ""
}
