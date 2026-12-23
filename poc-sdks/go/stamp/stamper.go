// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package stamp

import (
	"errors"
	"fmt"
	"slices"

	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
)

// errNoInbound refuses to stamp onto a chain that is not there.
var errNoInbound = errors.New("paztport stamp: there is no inbound chain to stamp onto")

// Stamper stamps one service's outbound calls and its responses. It is framework-neutral: a transport
// hands it the chain a request arrived with and the binding of what it is about to send, and sends what
// comes back.
//
// An origin starts a chain; any other service appends to the one it received, and refuses to stamp
// without one, because only entry points start chains. Every stamp carries its own time.
//
// A Stamper never changes itself, so it is safe for concurrent use if its NewRID and Now are.
type Stamper struct {
	// Svc is the service the stamper signs as: every stamp's svc.
	Svc string
	// Inst is the service's instance, as it reports it.
	Inst string
	// Key is the service's private key, in the suite its keyring lists its public key under.
	Key keys.Private
	// Origin reports whether the service is an entry point, which starts each request's chain.
	Origin bool
	// NewRID returns a fresh request id for each chain an origin starts. Only an origin needs it.
	NewRID func() string
	// Now returns the time, in milliseconds since the Unix epoch, that a stamp is signed at.
	Now func() int64
}

// Next stamps an outbound call to receiver, committing to block, the claims this service attaches to it (its
// stamp's ext is block.Commit()), and returns the chain to send and the bundle's proof for the route it
// completes: the chain's route from its rcv values ([RouteOf]), so that a receiver of the form svc#operation
// selects the proof for that operation's route. The proof is nil when the bundle holds none. The new stamp's
// proof commits to that proof, or is "" when there is none (wire.md, The proof commitment): the caller sends
// the proof returned, exactly, or none when it is nil, and never another.
//
// An origin starts a chain of one stamp, with a new rid, sess "" and prev "", and ignores inbound. Any
// other service appends a stamp to inbound with inbound's rid, its last stamp's sess and the link to that
// stamp ([PrevOf] of its sig) as prev; inbound itself is not changed, and without it there is nothing to stamp
// onto. Next also refuses fields that Sign refuses, a Svc or receiver that is not a route node
// ([policy.ValidNode]), since no verified chain holds a stamp by or to one, an inbound chain whose last sig is
// not canonical base64url, and a bundle whose proof for the route no verifier would read
// ([policy.Proof.Wire]). The caller sends the blocks it received, then block, beside the chain (wire.md, Blocks).
func (s *Stamper) Next(
	inbound Chain, receiver, bind string, block Block, bundle policy.ProofBundle,
) (Chain, *policy.Proof, error) {
	var before Chain // the stamps the new one follows: none at an origin
	var rid, sess, prev string
	if s.Origin {
		if s.NewRID == nil {
			return nil, nil, errors.New("paztport stamp: an origin stamper has no NewRID")
		}
		rid = s.NewRID()
	} else {
		if len(inbound) == 0 {
			return nil, nil, errNoInbound
		}
		last := inbound[len(inbound)-1]
		link, err := PrevOf(last.Sig)
		if err != nil {
			return nil, nil, err
		}
		before = inbound
		rid, sess, prev = inbound[0].RID, last.Sess, link
	}
	// The route the new stamp completes is known before it is signed: the chain's first svc, each rcv, then
	// receiver. The proof looked up for it is the one the stamp commits to and the one returned.
	sent := proof(bundle, routeWith(before, s.Svc, receiver))
	st, err := s.sign(rid, sess, receiver, bind, block, sent, prev)
	if err != nil {
		return nil, nil, err
	}
	return slices.Concat(before, Chain{st}), sent, nil
}

// routeWith returns the route of before, a call's chain so far, once a stamp by svc to receiver is added: the
// route [RouteOf] gives the whole chain, which reads only each stamp's svc and rcv.
func routeWith(before Chain, svc, receiver string) string {
	return RouteOf(slices.Concat(before, Chain{{Svc: svc, Rcv: receiver}}), true)
}

// Boundary stamps the call that leaves this organisation for partnerEntry, the partner's entry service,
// inside the session sess, committing to block, the boundary block it sends. It returns a chain of that one stamp
// and the bundle's proof for the route Svc/partnerEntry, or nil when the bundle holds none. The stamp's proof
// commits to that proof, or is "" when there is none: the caller sends the proof returned, or none.
//
// The stamp stands alone: prev is "", because the partner holds only this service's key, not the keys of
// the internal chain's signers, whose stamps stay here as evidence. It carries the internal chain's rid.
// Boundary refuses an empty sess, since a stamp with prev "" and no session would be a valid in-mesh
// origin stamp, an empty chain, and a Svc or partnerEntry that is not a route node ([policy.ValidNode]).
//
// Boundary checks nothing about verified but that it has stamps. The boundary stamp vouches for the
// request that led to it, so pass only a chain that passed the live order at this service.
func (s *Stamper) Boundary(
	verified Chain, sess, partnerEntry, bind string, block Block, bundle policy.ProofBundle,
) (Chain, *policy.Proof, error) {
	if len(verified) == 0 {
		return nil, nil, errNoInbound
	}
	if sess == "" {
		return nil, nil, errors.New("paztport stamp: a boundary stamp needs a session id")
	}
	sent := proof(bundle, policy.JoinRoute(s.Svc, partnerEntry))
	st, err := s.sign(verified[0].RID, sess, partnerEntry, bind, block, sent, "")
	if err != nil {
		return nil, nil, err
	}
	return Chain{st}, sent, nil
}

// Respond stamps the response to the request whose chain is inbound: one more stamp on that chain, which
// the caller appends to the chain it sent. Its rcv is the caller, the last stamp's svc; its rid and sess
// are the request's; its bind is ResponseBinding(resultHash, callID); its ext commits to block, the
// responder's own claims about its answer; its proof is "", since a response sends no proof; and its prev is
// the link to the last stamp ([PrevOf] of its sig). Over HTTP, resultHash is the HTTP result hash of the status
// and body sent, and callID the request's rid.
//
// A response stamp is shaped like a request stamp, so on a chain nobody checked it would let anyone have this
// service sign a hand-over it never made: the stamp's rid, sess and rcv would be the forger's choice, and its
// prev would link it after any stamp whose sig the forger holds. So an origin, which starts each request tree
// afresh, never responds, and Respond refuses to; any other service passes only a chain that passed the live
// order here. Respond also refuses an empty chain, a binding that ResponseBinding refuses, a Svc that is not a
// route node ([policy.ValidNode]), a last stamp whose svc is not one, and a last sig that is not canonical
// base64url.
func (s *Stamper) Respond(inbound Chain, resultHash, callID string, block Block) (Stamp, error) {
	if s.Origin {
		return Stamp{}, errors.New("paztport stamp: an origin never responds")
	}
	if len(inbound) == 0 {
		return Stamp{}, errNoInbound
	}
	bind, err := ResponseBinding(resultHash, callID)
	if err != nil {
		return Stamp{}, err
	}
	last := inbound[len(inbound)-1]
	link, err := PrevOf(last.Sig)
	if err != nil {
		return Stamp{}, err
	}
	return s.sign(inbound[0].RID, last.Sess, last.Svc, bind, block, nil, link)
}

// sign signs a stamp by this service at the time Now gives, committing to block and to sent, the proof the
// caller sends with the stamp, nil for none. Every stamp the stamper writes is made here, so the proof a stamp
// commits to is always the one its writer hands back to be sent.
func (s *Stamper) sign(rid, sess, rcv, bind string, block Block, sent *policy.Proof, prev string) (Stamp, error) {
	if s.Now == nil {
		return Stamp{}, errors.New("paztport stamp: Stamper.Now must be a clock")
	}
	if err := policy.ValidService(s.Svc); err != nil {
		return Stamp{}, fmt.Errorf("paztport stamp: can't sign: the svc is not a service name: %w", err)
	}
	if err := policy.ValidReceiver(rcv); err != nil {
		return Stamp{}, fmt.Errorf("paztport stamp: can't sign: the rcv is not a receiver: %w", err)
	}
	commitment, err := policy.CommitProof(sent)
	if err != nil {
		return Stamp{}, fmt.Errorf("paztport stamp: can't sign: the proof to send has no commitment: %w", err)
	}
	return Sign(Stamp{
		Svc: s.Svc, Inst: s.Inst, RID: rid, TS: s.Now(), Sess: sess, Rcv: rcv, Bind: bind, Ext: block.Commit(),
		Proof: commitment, Prev: prev,
	}, s.Key)
}

// proof returns the bundle's proof for route, or nil when it holds none.
func proof(bundle policy.ProofBundle, route string) *policy.Proof {
	p, ok := bundle.ProofFor(route)
	if !ok {
		return nil
	}
	return &p
}
