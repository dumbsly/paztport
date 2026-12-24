// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package paztporthttp

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"

	"github.com/dumbsly/paztport/poc-sdks/go/influence"
	"github.com/dumbsly/paztport/poc-sdks/go/intent"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// Receivers maps the host a call is sent to onto the receiver's policy name, where the host is not the
// name: an address, a load balancer's name, or a name inside another network. The name a call's stamp
// is addressed to is the deployment's configuration, never something the request or the destination
// says, so it is kept in a table the operator writes. Build one with [NewReceivers], which keeps each
// host with its ASCII letters in lower case, as [Receivers.Name] looks it up; the zero Receivers maps
// nothing. A host holding a byte outside ASCII has no name. A Receivers never changes once built.
type Receivers struct {
	byHost map[string]string // each host, its ASCII letters in lower case, to its policy name
}

// NewReceivers returns the mapping byHost gives, host to policy name, as its own copy. It refuses a
// blank host or name; a name that is not a route node ([policy.ValidNode]), since a call to it could
// never be stamped; a name holding '#', since each name is a service's and an operation is named per
// call, not per host; a host that [Receivers.Name] could never match, one with a port, a colon outside
// an IPv6 address's brackets, or a byte outside ASCII; and two hosts that differ only in the case of
// their ASCII letters, since a host is matched in any case.
func NewReceivers(byHost map[string]string) (Receivers, error) {
	r := make(map[string]string, len(byHost))
	for host, name := range byHost {
		if blank(host) || blank(name) {
			return Receivers{}, errors.New("paztport http: a receiver's host and policy name must not be blank")
		}
		if err := policy.ValidNode(name); err != nil {
			return Receivers{}, fmt.Errorf("paztport http: a receiver's policy name: %w", err)
		}
		if strings.Contains(name, "#") {
			return Receivers{}, errors.New("paztport http: a receiver's policy name must name a service, with no '#'")
		}
		if !isASCII(host) {
			return Receivers{}, errors.New("paztport http: a receiver host must be ASCII")
		}
		if hostOf(host) != host {
			return Receivers{}, errors.New("paztport http: a receiver host must be a host alone, with no port")
		}
		key := lowerASCII(host)
		if _, dup := r[key]; dup {
			return Receivers{}, errors.New("paztport http: a receiver host is listed twice, in different cases")
		}
		r[key] = name
	}
	return Receivers{byHost: r}, nil
}

// blank reports whether s is empty or only white space.
func blank(s string) bool {
	return strings.TrimFunc(s, unicode.IsSpace) == ""
}

// isASCII reports whether every byte of s is below 0x80.
func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// lowerASCII returns s with its ASCII letters A to Z in lower case, and every other byte as it is.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// Name returns the receiver's policy name for a call to host, which may carry a port, and whether the
// host has one. A host with nothing before its port, or a byte outside ASCII, has no name, mapped or not,
// and the call is not stamped. Otherwise the name is the one the host is mapped to or, when it is mapped
// to none, the host itself with its ASCII letters in lower case. The port is ignored, and the host
// matched in any case, as DNS matches it, but otherwise exactly: an IPv6 address keeps its brackets
// ("[::1]:8443" is the host "[::1]") and a trailing dot is kept, so "orders." is not "orders". The name
// is also the call's target: its response must be stamped by it, and what the response adds to the
// influence comes from "http:<name>".
func (r Receivers) Name(host string) (string, bool) {
	host = hostOf(host)
	if host == "" || !isASCII(host) {
		return "", false
	}
	host = lowerASCII(host)
	if name, ok := r.byHost[host]; ok {
		return name, true
	}
	return host, true
}

// hostOf returns hostport without its port: up to and including the closing bracket of an IPv6 address,
// and otherwise up to the first colon.
func hostOf(hostport string) string {
	if strings.HasPrefix(hostport, "[") {
		if end := strings.IndexByte(hostport, ']'); end >= 0 {
			return hostport[:end+1]
		}
		return hostport
	}
	host, _, _ := strings.Cut(hostport, ":")
	return host
}

// Caller is one service's caller over HTTP. It stamps each call the service makes, with [Caller.Stamp],
// and checks each response against the chain it sent, with [Caller.Check]. An adapter removes every header of
// the call that [wire.IsPaztport] names, then sets the headers Stamp returns, sends the call, reads the
// response whole, and hands it to Check before anything reads it.
//
// A Caller never changes itself, so it is safe for concurrent use when its Stamper and Verifier are.
type Caller struct {
	// Stamper is this service's stamper. Its Svc is the caller's own name, which every response stamp
	// must be addressed to. It is required.
	Stamper *stamp.Stamper
	// Bundle is this service's proof bundle; a call whose route it holds no proof for is sent without
	// one.
	Bundle policy.ProofBundle
	// Verifier is this service's verifier, pinned to its own policy material, or nil for a service that
	// holds none: it checks no response, so every response counts as one local-untrusted entry. Its nonce
	// cache can stay in memory, apart from a receiver's shared one: a response stamp chains onto the stamp
	// this caller sent, so only the replica that sent the call can check its answer, and there is nothing
	// to share. [Caller.Check] returns the cache's error, when it could not answer.
	Verifier *verify.Verifier
	// Operations are the operation tables of the receivers this service calls, by service name, or nil for
	// none. For a receiver whose table it holds, [Caller.Stamp] names the operation the call matches in the
	// stamp's rcv and, where that operation declares a key, reads the call's key value from the target, so
	// that the call is made once per request tree for each item. A receiver it holds no table for is named
	// by its service alone, and called once per request tree. Each table must be covered by the signed root
	// ([policy.OperationTable.CoveredBy]): a caller must not use a table the root does not cover. Each must
	// be held under its own Service, or [Caller.Stamp] refuses the calls to that service.
	//
	// An embedder may still pass "svc#operation" with no table held; that call reads no key value, so for a
	// keyed operation the caller's response key is the unkeyed one and its own check refuses the second
	// item's response REPLAY; hold the receiver's table to call a keyed operation per item.
	Operations map[string]policy.OperationTable
	// Extensions is this service's extension settings, for a caller with no Verifier: whether it acts on
	// influence decides the block each call's stamp signs. Beside a Verifier the settings are the Verifier's,
	// and this must be the zero value or equal to them, or Stamp panics: a service states its settings once.
	Extensions verify.Extensions
	// Requires holds, by the service name of each receiver this service calls, the extensions this service
	// requires of it, which its own block on each call to that receiver lists (wire.md, Blocks): a receiver that
	// acts on none of them refuses the call. A receiver not held requires nothing. Each name must be an extension
	// name, and none twice, or Stamp refuses the calls to that receiver.
	Requires map[string][]string
}

// Outbound is one call, stamped: the headers to send with it and what was stamped and sent, which
// [Caller.Check] checks its response against.
type Outbound struct {
	// Headers are the headers to set on the call, in order: X-Path-Chain, then X-Path-Proof when the
	// bundle holds a proof for the route, which the call's stamp commits to, then X-Path-Extensions, which every call carries, the empty blocks of
	// an origin's call included.
	// The adapter first removes every header the request carries that [wire.IsPaztport] names, all values,
	// then sets each one of these, replacing and never appending. A gateway's external processor also
	// removes every such header from the response it passes back.
	Headers []wire.Header
	// Sent is the chain sent, ending in this call's stamp, whose rcv is the receiver's policy name, with
	// the operation when the call names one. The service it names is the response's target.
	Sent stamp.Chain
	// Blocks are the blocks sent, one per stamp of Sent: those the request carried, unchanged, then this call's
	// own, to which its stamp commits.
	Blocks stamp.Blocks
	// Proof is the proof sent with it, in X-Path-Proof, or nil for none. The last stamp of Sent commits to it,
	// and holds "" where there is none (wire.md, The proof commitment), so [Caller.Check] checks the response
	// with this proof and no other.
	Proof *policy.Proof
	// Key is the call's key value, "" for none: the one the receiver's operation table gave for the call
	// when the stamp names an operation that declares a key. [Caller.Check] keeps it in the response's
	// nonce key ([wire.ResponseNonceKey]).
	Key string
}

// Received is what a response contributes to the request that made the call.
type Received struct {
	// Check is the check of the response's attestation, or nil when the caller has no verifier and
	// nothing was checked.
	Check *wire.ResponseCheck
	// Entries are the influence entries the response adds, as [influence.ResponseEntries] gives them: its labels
	// where the whole response verified, otherwise one local-untrusted entry, never dropped. A caller with no
	// verifier, or one that does not act on influence, is handed no label, so every response adds that one entry.
	// The embedder adds them to its request's influence, a refused response's included.
	Entries []influence.Entry
	// Refused reports that the response failed check 9c, EXTENSION_REQUIRED: it requires an extension this caller
	// does not act on, such as influence for labels it would drop. The embedder fails the call, hands the response
	// to nothing and does not retry it, since the handler ran (verification.md, A response, at the caller).
	Refused bool
}

// Stamp stamps a call to receiver, the receiver's policy name, after the chain inbound carries, and returns
// the headers to send it with. An embedder that names operations passes the name, '#' and the operation the call
// invokes: "payment#pay". method and target are the request's as sent: target is the request target in origin
// form, the raw path, then "?" and the raw query, exactly as the transport writes it on the wire (for net/http's
// client, req.URL.RequestURI(); for a gateway's external processor, the :path header), never one received and
// then rebuilt from a parsed URL. body is the body, whole.
//
// inbound is what the request being served carries on, [Accepted.Inbound] or [PartnerAccepted.Inbound], the zero
// Inbound where there is none; an origin starts a new chain and ignores it, and any other service needs its
// chain. The call sends the blocks inbound holds unchanged, one empty block per stamp where it holds none, then
// this service's own block, to which its stamp commits (wire.md, Blocks). Where the service's settings act on
// influence, its own block names influence with added, what it added itself for the request so far, the
// responses to its own calls among them and never what it received, which travels on in its own blocks, [] where
// it added nothing (influence.md, The every-stamp rule). Otherwise added is not sent, and its block names nothing.
// Either way the block requires what [Caller.Requires] holds for the receiver's service. Neither inbound nor
// added is changed.
//
// A gateway's external processor, an origin that stamps the requests it lets in, calls Stamp with the zero
// Inbound and no added: the headers are then X-Path-Chain, holding the one origin stamp, X-Path-Proof when the
// bundle holds the route's proof, and X-Path-Extensions, holding the origin's one block. Whoever sends the call
// first removes every header the request carries that [wire.IsPaztport] names, all values, then sets each header
// Stamp returns, replacing and never appending; a gateway's external processor also removes them from the
// response it passes back.
//
// Where the caller holds the table of the receiver's service (see [Caller.Operations]), the call is
// matched against it on method and the raw path and raw query of target, nothing decoded. A receiver
// named by its service alone is addressed to the operation matched, "payment#pay"; one that names an
// operation must name the one matched; and the key value of a keyed operation, read from the target, is
// kept in [Outbound.Key].
//
// Stamp refuses inbound blocks that are not one per stamp of inbound's chain, blocks beside no chain, an empty
// method or target, which no request has, a method or target that is not valid UTF-8, which has no binding (see
// [wire.Bind]), a receiver that is no [policy.ValidReceiver], an added entry or a Requires list that no block can
// hold, blocks whose header would pass the wire limit, 256 KiB, since nothing is dropped to make room, and
// whatever the stamper refuses: a stamper whose svc is not a route node (see [policy.ValidNode]). Where the
// caller holds the table, it refuses a call no operation matches, a receiver naming another operation than the
// call matches, and a call to a keyed operation that gives no key value, such as a percent-encoded segment.
// Nothing is signed in any of these cases, and the error of the last two names the receiver and operation, never
// the target or any value of the call. It refuses, too, every call to a service whose table it holds under
// another service's name, signing nothing.
//
// It panics on a caller whose Extensions differ from its Verifier's, a fault in the program.
//
// An embedder may still pass "svc#operation" with no table held; that call reads no key value, so for a
// keyed operation the caller's response key is the unkeyed one and its own check refuses the second item's
// response REPLAY; hold the receiver's table to call a keyed operation per item.
func (c *Caller) Stamp(
	method, target, receiver string, body []byte, inbound Inbound, added []influence.Entry,
) (Outbound, error) {
	return c.stamp(method, target, receiver, body, inbound, added, "")
}

// StampWithFacts stamps an origin's call as [Caller.Stamp] stamps one with the zero Inbound, and states facts
// for the request (intent.md, The origin's part): the origin's own block holds them as its one item under
// intent, [intent.Facts.Item], beside its influence where the service acts on that too, and its stamp commits to
// the block. Every later hop forwards the block unchanged, so a receiver that requires a fact reads it as the
// origin signed it. The facts are values the origin's application acts on; nothing is read from body.
//
// Only an origin states facts, so the call takes no inbound chain. It refuses a caller whose Stamper is no
// origin, since a later hop's item would be its own statement, which every receiver refuses INTENT_MISMATCH; a
// caller whose settings do not act on intent, since a name in a block's items says its signer acts on it; and
// facts that hold none, since an origin with no facts puts no item and calls Stamp. It refuses, too, what Stamp
// refuses. Nothing is signed in any of these cases, and no error quotes a fact. It panics where Stamp panics.
func (c *Caller) StampWithFacts(
	method, target, receiver string, body []byte, added []influence.Entry, facts intent.Facts,
) (Outbound, error) {
	if !c.Stamper.Origin {
		return Outbound{}, errors.New("paztport http: only an origin states intent; nothing is sent")
	}
	if !settings(c.Verifier, c.Extensions, "caller").ActsOnName(intent.Name) {
		return Outbound{}, errors.New("paztport http: stating intent needs settings that act on intent; nothing is sent")
	}
	item, err := facts.Item()
	if err != nil {
		return Outbound{}, fmt.Errorf("paztport http: an origin with no facts states none; nothing is sent: %w", err)
	}
	return c.stamp(method, target, receiver, body, Inbound{}, added, item)
}

// stamp is Stamp, with the origin's intent item where item is not "", which only StampWithFacts passes.
func (c *Caller) stamp(
	method, target, receiver string, body []byte, inbound Inbound, added []influence.Entry, item string,
) (Outbound, error) {
	ext := settings(c.Verifier, c.Extensions, "caller")
	// One block per inbound stamp (wire.md, Blocks): any other list would be signed into a call the next hop
	// refuses at check 9a, so it is refused before anything is signed. Blocks given with no chain, even none, are
	// the embedder passing what belongs to no request, so they are refused too.
	if inbound.Blocks != nil && len(inbound.Chain) == 0 {
		return Outbound{}, errors.New("paztport http: blocks given with no inbound chain; nothing is sent")
	}
	if inbound.Blocks != nil && len(inbound.Blocks) != len(inbound.Chain) {
		return Outbound{}, errors.New("paztport http: the inbound blocks are not one per inbound stamp; nothing is sent")
	}
	if method == "" || target == "" {
		return Outbound{}, errors.New("paztport http: can't stamp a call with an empty method or target")
	}
	bind, err := wire.Bind(method, target, body)
	if err != nil {
		return Outbound{}, err
	}
	receiver, key, err := c.operate(method, target, receiver)
	if err != nil {
		return Outbound{}, err
	}
	own, err := c.ownBlock(ext, policy.Service(receiver), added, item)
	if err != nil {
		return Outbound{}, err
	}
	var blocks stamp.Blocks
	if !c.Stamper.Origin && len(inbound.Chain) > 0 {
		if blocks = slices.Clone(inbound.Blocks); blocks == nil {
			blocks = make(stamp.Blocks, len(inbound.Chain))
		}
	}
	blocks = append(blocks, own)
	// Written before anything is signed: blocks past the wire limit are refused here, and nothing is dropped.
	blocksTok, err := wire.EncodeBlocks(blocks)
	if err != nil {
		return Outbound{}, fmt.Errorf("paztport http: the call to %s has no blocks header; nothing is sent: %w",
			policy.Service(receiver), err)
	}
	chain, proof, err := c.Stamper.Next(inbound.Chain, receiver, bind, own, c.Bundle)
	if err != nil {
		return Outbound{}, err
	}
	chainTok, err := wire.EncodeChain(chain)
	if err != nil {
		return Outbound{}, err
	}
	headers := []wire.Header{{Name: wire.Chain, Value: chainTok}}
	if proof != nil {
		proofTok, err := wire.EncodeProof(*proof)
		if err != nil {
			return Outbound{}, err
		}
		headers = append(headers, wire.Header{Name: wire.Proof, Value: proofTok})
	}
	headers = append(headers, wire.Header{Name: wire.Extensions, Value: blocksTok})
	return Outbound{Headers: headers, Sent: chain, Blocks: blocks, Proof: proof, Key: key}, nil
}

// ownBlock returns this service's own block for a call to the service named service (influence.md, The
// every-stamp rule): where ext acts on influence, influence named with added, [] when it added nothing;
// otherwise a block that names nothing, the empty block where nothing is required of the receiver. Either
// requires what c.Requires holds for service. Where item is not "", it is the origin's intent item, and the block
// also names intent with it alone (intent.md, The origin's part).
func (c *Caller) ownBlock(
	ext verify.Extensions, service string, added []influence.Entry, item string,
) (stamp.Block, error) {
	requires := c.Requires[service]
	var own stamp.Block
	var err error
	if ext.ActsOnName(influence.Name) {
		own, err = influence.RequestBlock(added, requires)
	} else {
		own, err = stamp.NewBlock(nil, requires)
	}
	if err == nil && item != "" {
		// The block as it is without facts, with the item added: its influence items are the texts just written.
		items := map[string][]string{intent.Name: {item}}
		if entries, named := own.Items(influence.Name); named {
			items[influence.Name] = entries
		}
		own, err = stamp.NewBlock(items, requires)
	}
	if err != nil {
		return stamp.Block{}, fmt.Errorf("paztport http: the call to %s has no block; nothing is sent: %w", service, err)
	}
	return own, nil
}

// operate names the receiver a call is stamped to and returns its key value, "" for none, from the table the
// caller holds for the receiver's service: receiver unchanged, and no key, where it holds none.
func (c *Caller) operate(method, target, receiver string) (named, key string, err error) {
	service, asked, hasOperation := strings.Cut(receiver, "#")
	table, ok := c.Operations[service]
	if !ok {
		return receiver, "", nil
	}
	if table.Service != service {
		return "", "", fmt.Errorf("paztport http: the operation table held for %s is another service's; nothing is sent",
			service)
	}
	path, query, _ := strings.Cut(target, "?")
	operation, matched := table.Match(method, path, query)
	if !matched {
		return "", "", fmt.Errorf("paztport http: no operation of %s matches the call; nothing is sent", service)
	}
	named = service + "#" + operation
	if hasOperation && asked != operation {
		return "", "", fmt.Errorf(
			"paztport http: the call to %s is not the operation of %s its method and target match; nothing is sent",
			receiver, service)
	}
	if table.Keyed(operation) {
		if key, ok = table.KeyValue(operation, path, query); !ok {
			return "", "", fmt.Errorf("paztport http: the call to %s has no key value; nothing is sent", named)
		}
	}
	return named, key, nil
}

// Check checks the response to the call o, as Stamp returned it, with responseHeader, the X-Path-Response
// header's first value as received, "" when it is absent, status, and body whole, and returns what it
// contributes. With a verifier it runs [wire.CheckResponse] on the chain, blocks and proof o sent, as received by
// this service, and the response adds what [influence.ResponseEntries] gives for the check's result and the
// response stamp's items under influence ([Received.Entries]). A response to a caller with no verifier is
// checked by none, and is never refused. Each entry has src "http:<target>" and h the result hash. The target is
// the service the rcv of o's last stamp names, without any operation ([policy.Service]): a call to "payment#pay"
// adds entries from "http:payment".
//
// The response's nonce key is the JCS text of [rid, last rcv, "resp"], or of [rid, last rcv, key, "resp"] where o
// has a key ([wire.ResponseNonceKey]).
//
// ctx reaches only the verifier's nonce cache. The error is the cache's, when it could not answer, and
// comes with the zero Received; the response then counts for nothing it can vouch for, and the embedder
// fails the call. Check panics, as [wire.CheckResponse] does, on an o whose Blocks are not one per stamp of
// Sent, which Stamp never returns.
func (c *Caller) Check(
	ctx context.Context, o Outbound, responseHeader string, status int, body []byte,
) (Received, error) {
	var target string
	if len(o.Sent) > 0 {
		target = policy.Service(o.Sent[len(o.Sent)-1].Rcv)
	}
	src := "http:" + target
	if c.Verifier == nil {
		return Received{Entries: influence.ResponseEntries("", nil, src, wire.ResultHash(status, body))}, nil
	}
	rc, err := wire.CheckResponse(ctx, c.Verifier, o.Sent, o.Blocks, o.Proof, responseHeader, status, body,
		c.Stamper.Svc, o.Key)
	if err != nil {
		return Received{}, err
	}
	return Received{
		Check:   &rc,
		Entries: influence.ResponseEntries(rc.Result.Reason, rc.Response(influence.Name), src, rc.ResultHash),
		Refused: rc.Result.Reason == reason.ExtensionRequired,
	}, nil
}
