// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package boundary

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"maps"
	"slices"
	"sync"

	"github.com/dumbsly/paztport/poc-sdks/go/influence"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/exact"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/session"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// ErrNotVerified is Begin's refusal of a request whose chain did not pass the live order at this hop: an
// origin's, one served by a hop that is off or has no verifier, one that failed in audit mode, and work
// outside any request. Nothing is signed or sent for it, the handshake included.
var ErrNotVerified = errors.New("paztport boundary: the request's chain did not pass the live order here, " +
	"so nothing is signed or sent")

// ErrRequirementUnmet says the egress made no call, because the session open with the partner does not meet
// Config.Requirement (sessions.md, Between organisations, step 6). Begin returns it for such a session already
// open, with no exchange, and Answer after the handshake that opens one, ending the exchange Failed; nothing of
// the call is sent either way. The partner ran nothing for it, so the embedder fails the request; the call is
// not retried in that session.
var ErrRequirementUnmet = errors.New(
	"paztport boundary: the partner's session does not meet the requirement; no call was made")

// ErrCallUnanswered is NoAnswer's refusal of a call: an unanswered call ends nothing. The partner may have
// acted on it, so it is not retried; nothing came back, so nothing joins the request's influence; and the
// session is kept. The embedder abandons the exchange and fails the request.
var ErrCallUnanswered = errors.New("paztport boundary: an unanswered call ends nothing: abandon the exchange")

var (
	errFinished = errors.New("paztport boundary: the exchange has ended")
	errNotBegun = errors.New("paztport boundary: the exchange was not begun by Egress.Begin")
)

// contentType is the header every step is sent with: a handshake's request and a call are both JSON.
var contentType = wire.Header{Name: "Content-Type", Value: wire.ContentType}

// placeholderID stands in for a session id, of the same form, when Begin checks that a call can be
// stamped before any session is open: an id's text cannot change whether a stamp can be signed.
var placeholderID = b64.Encode(make([]byte, sha256.Size))

// Config is an egress's configuration: its own stamper, proof bundle and policy material, the partner it
// calls and the partner's pinned policy key, its boundary key, how long it keeps a session no call uses,
// its clock, its extension settings and what it requires of the partner. Every member but the last two is
// required. New refuses a configuration that lacks one of the settings it names; the material itself is the
// partner's to judge, in the handshake and on each call.
type Config struct {
	// Stamper is the egress service's stamper. Its Svc and Inst are the boundary stamp's, its key signs
	// it, a key the egress's signed keyring holds for Svc, and its clock dates it.
	Stamper *stamp.Stamper
	// Bundle is the egress service's proof bundle, its Service the Stamper's Svc, which must hold the
	// proof for the route <Svc>/<Partner>: the sender's root must hold that route, and every call in an
	// attested session sends its proof.
	Bundle policy.ProofBundle
	// Root and Keyring are the egress's own signed root and keyring, which every handshake presents. They
	// are not checked here: material that does not verify under PolicyKey, or is no longer current, gives
	// no attested session, so every call goes out in an unsafe one and its Outcome.Attested is false. The
	// egress presents the material it was built with, so renewed files need a new Egress.
	Root    policy.Root
	Keyring policy.KeyringFile
	// PolicyKey is the egress's own policy public key, as its key text: the key the partner pinned. Every
	// handshake sends it to the partner, so it must be a public key this SDK can use: New refuses any other
	// text, a private key's among them.
	PolicyKey string
	// Partner is the partner's entry service, from this side's configuration: the receiver of every
	// boundary stamp, the service whose key a handshake's reply must be signed by, and the source,
	// "http:<Partner>", of every answer the partner gives.
	Partner string
	// PartnerPolicyKey is the partner's policy public key, as its key text, pinned out of band: a reply is
	// checked against it. It must be a key this SDK can use, since nothing verifies under any other.
	PartnerPolicyKey string
	// BoundaryKey is the egress's boundary key, influence.KeyLength bytes, which salts the commitments it
	// sends and never leaves the sender (see influence.LoadBoundaryKey). New keeps its own copy, where no print
	// of the Egress reaches it. A Config is the embedder's own value: printing one prints this key's bytes.
	BoundaryKey []byte
	// IdleMs is how long, in milliseconds, a session no call has used is kept: the next call after it opens
	// a new one. It must be positive. The spec does not set it; it should be below the partner's own.
	IdleMs int64
	// Now is the egress's clock, in milliseconds since the Unix epoch: it ages a session and is the time a
	// handshake's reply is judged at. It must be safe for concurrent use.
	Now func() int64
	// Extensions is the egress's own extension settings, which decide what its boundary block names. They are
	// read from no Accepted, so they need not be its receiver's: an egress that acts on influence behind a
	// receiver that does not names nothing, since nothing then says what the internal stamps' blocks name. The
	// zero value acts on nothing, so the boundary block names nothing.
	Extensions verify.Extensions
	// Requirement is what the egress requires of the partner (sessions.md, A client that requires extensions):
	// it makes calls only in an attested session whose reply lists each required name, unless its switch lets
	// it go on without them, and each call's block requires what the session allows. The zero Requirement
	// requires nothing.
	Requirement session.Requirement
}

// Egress is an organisation's way out to one partner: it keeps the session open with that partner, which
// every call shares, and makes each call's exchange. It sends nothing itself.
//
// An Egress is safe for concurrent use: one mutex guards its session, and it is never held while the
// embedder sends. Exchanges that find no session open each run their own handshake, and the session that
// lands last is the one kept; each such exchange still makes its call in the session its own handshake
// opened, which the partner keeps alongside the others. A partner keeps only so many sessions for one peer
// and evicts its least recently used, so a burst of first calls that opens more than that evicts sessions
// still in use, whose calls are then answered SESSION_UNKNOWN; an embedder that expects such bursts sends
// one call first.
type Egress struct {
	// cfg is the configuration New was given, less its BoundaryKey, which is kept in boundaryKey.
	cfg Config
	// bundle holds the one proof the egress sends, its own copy.
	bundle policy.ProofBundle
	// boundaryKey returns the egress's own copy of the boundary key. The key sits behind a function so that no
	// print of an Egress writes its bytes: fmt and log/slog print a function as an address, where they would
	// print a byte slice in an unexported field byte by byte.
	boundaryKey func() []byte

	mu      sync.Mutex
	current *partnerSession
}

// partnerSession is a session open with the partner: its id, whether it is attested and what calls may be
// made in it, all fixed once it is opened, and when a call last took it, which only the Egress's mutex guards.
type partnerSession struct {
	id       string
	attested bool
	calls    session.Calls
	lastUsed int64
}

// New returns an egress, with no session open yet, configured by its own copy of cfg, the stamper, keyring
// and proof included, so that nothing the caller changes later reaches an exchange. It refuses a
// configuration with no stamper or one whose Svc is empty, a bundle that is not the stamper's service's
// or holds no key (Config.Stamper.Key), a bundle that is not the stamper's service's or holds no proof for the
// route <Svc>/<Partner>, no partner, no partner policy key or own policy key, a boundary key that is not
// influence.KeyLength bytes, an IdleMs that is not positive, or no clock.
//
// Each of the two policy keys must be a public key this SDK can use: a key text, in a suite it implements, whose
// bytes are a public key of that suite. Text that is not a key text is refused, as an earlier wire version's key
// with no suite is; so is a key in a suite the SDK does not implement, under which it could check nothing; and
// so is a private key's text, which is a key text by its grammar and must never be sent: the egress puts its own
// PolicyKey in every handshake. Each cause has its own message, and no refusal quotes a key.
func New(cfg Config) (*Egress, error) {
	if cfg.Stamper == nil || cfg.Stamper.Svc == "" {
		return nil, errors.New("paztport boundary: Config.Stamper must name the egress service")
	}
	route := policy.JoinRoute(cfg.Stamper.Svc, cfg.Partner)
	proof, hasProof := cfg.Bundle.ProofFor(route)
	switch {
	case cfg.Partner == "":
		return nil, errors.New("paztport boundary: Config.Partner must name the partner's entry service")
	case cfg.PartnerPolicyKey == "":
		return nil, errors.New("paztport boundary: Config.PartnerPolicyKey must be the partner's pinned policy key")
	case cfg.PolicyKey == "":
		return nil, errors.New("paztport boundary: Config.PolicyKey must be the egress's own policy key")
	case cfg.Stamper.Key.IsZero():
		return nil, errors.New("paztport boundary: Config.Stamper.Key must be the egress service's private key")
	case unusable(cfg.PolicyKey) != "":
		return nil, errors.New("paztport boundary: Config.PolicyKey" + unusable(cfg.PolicyKey))
	case unusable(cfg.PartnerPolicyKey) != "":
		return nil, errors.New("paztport boundary: Config.PartnerPolicyKey" + unusable(cfg.PartnerPolicyKey))
	case len(cfg.BoundaryKey) != influence.KeyLength:
		return nil, errors.New("paztport boundary: Config.BoundaryKey must be 32 bytes")
	case cfg.IdleMs < 1:
		return nil, errors.New("paztport boundary: Config.IdleMs must be positive")
	case cfg.Now == nil:
		return nil, errors.New("paztport boundary: Config.Now must be a clock")
	case cfg.Bundle.Service != cfg.Stamper.Svc:
		return nil, errors.New("paztport boundary: Config.Bundle is not the bundle of Config.Stamper's service")
	case !hasProof:
		return nil, errors.New("paztport boundary: Config.Bundle holds no proof for the route <egress>/<partner>")
	}
	stamper := *cfg.Stamper
	cfg.Stamper = &stamper
	cfg.Keyring.Services = maps.Clone(cfg.Keyring.Services)
	boundaryKey := bytes.Clone(cfg.BoundaryKey)
	cfg.BoundaryKey = nil
	proof.Siblings = slices.Clone(proof.Siblings)
	bundle := policy.ProofBundle{
		Service: cfg.Bundle.Service, RootID: cfg.Bundle.RootID, Proofs: map[string]policy.Proof{route: proof},
	}
	cfg.Bundle = policy.ProofBundle{}
	return &Egress{cfg: cfg, bundle: bundle, boundaryKey: func() []byte { return boundaryKey }}, nil
}

// unusable returns the end of the refusal of a policy key New cannot take, one for each cause, or "" for a key
// text of a public key this SDK can use. It quotes nothing of the key.
func unusable(pin string) string {
	pub, err := keys.ParsePublic(pin)
	switch {
	case err != nil:
		return " is not a key text (<suite>.<base64url>): a key that names no signature suite was written for an " +
			"earlier wire version, so make new keys"
	case !keys.Implements(pub.Suite()):
		return " is in a signature suite this SDK does not implement, so nothing could be checked under it"
	case !pub.Usable():
		return " is in the suite " + pub.Suite() + " and its bytes are not a public key of it"
	}
	return ""
}

// Step is one POST the embedder sends to the partner, then feeds the answer back to its Exchange: a
// handshake's request, to wire.SessionPath, or the call itself.
type Step struct {
	// Handshake reports whether the step is a handshake rather than the call: the spec gives a handshake
	// its own timeout, and only a handshake may be passed to NoAnswer. A call is never one, whatever its
	// path.
	Handshake bool
	// Path is the request target, exactly as it is to be sent: wire.SessionPath for a handshake, and the
	// path Begin was given for the call.
	Path string
	// Body is the request's body, whole.
	Body []byte
	// Headers are the headers to send, in order: Content-Type, then for the call X-Path-Session, and in an
	// attested session X-Path-Chain, X-Path-Proof and X-Path-Extensions, which holds the one boundary block.
	Headers []wire.Header
	// Originals and Sent are set only on a call whose boundary block names influence: the influence the
	// request holds, normalised, and the blinded entries the block carries, both empty, not nil, when the
	// request holds none (influence.md, Opening an entry). Before sending the call, the embedder keeps them
	// under the request's rid and the partner, so that any entry sent can later be opened; it does not send the
	// call if it cannot keep them; once the call is given as a step its session counts as used all the same,
	// unlike a call Begin refuses before giving one. Every other step has neither.
	Originals, Sent []influence.Entry
}

// Outcome is how an exchange ended.
type Outcome struct {
	// Status and Body are the partner's answer to the call; both are zero when the exchange Failed. Body is
	// the Outcome's own copy.
	Status int
	Body   []byte
	// Attested reports whether the call went out in an attested session, stamped; an unsafe session's call
	// carries only the session id.
	Attested bool
	// Influence is what the request has added at the egress after the exchange: the entries Begin was given,
	// then one local-untrusted entry for the partner's answer, its src "http:<Partner>" and its h the answer's
	// wire.ResultHash. The partner does not attest what it answers, so its answer counts as untrusted
	// content, whatever the egress's settings. When the exchange Failed, it is what Begin was given. It is the
	// Outcome's own copy.
	Influence []influence.Entry
	// Failed reports that nothing of the call was sent: no session could be opened; the session opened does
	// not meet the requirement, and Answer's error is ErrRequirementUnmet; or, should signing fail in the
	// session just opened, the call could not be stamped in it, and Answer's error says why.
	Failed bool
}

// The phases of an exchange: which step it is waiting for the answer to.
type phase int

const (
	phaseFull phase = iota
	phaseReplacement
	phaseCall
	phaseDone
)

// Exchange is one call through the egress: the handshake when no session is open, then the call itself.
// The embedder sends each Step it is given and passes the answer to Answer, until Answer reports that the
// exchange has ended; Result then gives its Outcome. An Exchange is driven by one goroutine at a time.
type Exchange struct {
	e       *Egress
	inbound stamp.Chain
	added   []influence.Entry
	// names reports whether the boundary block names influence; originals and sent are then what Step keeps.
	names           bool
	originals, sent []influence.Entry
	path            string
	body            []byte
	bind            string
	phase           phase
	req             session.Request
	// first is the full handshake's check, carried to the replacement: "" where no reply was checked.
	first   session.Check
	sess    *partnerSession
	outcome Outcome
}

// Begin begins the call that POSTs body to path at the partner, for the request a accepted, and returns its
// exchange and the first step to send: the call itself, in the session open with the partner, or, when none
// is, the handshake that opens one. added is what this service added itself for the request since it was
// accepted, the answers to its own calls among them, never what it was handed on. path is the request target
// exactly as it is to be sent, the raw path and query, which the call's binding covers. Neither added nor body
// is changed or kept by reference.
//
// The boundary block names influence only when Config.Extensions acts on it and every stamp of the chain a
// verified names it, as a's hand-over shows; a hand-over from settings that do not act on influence shows
// nothing, so the block then names nothing too (influence.md, Blinded influence). Where it names influence,
// its items are the blinded entries of what the request holds, the entries handed on and then added, by
// influence.Reduce under the boundary key, [] when there are none. Otherwise it names nothing and no entry is
// blinded or kept. Either way it requires what the session allows (session.Requirement.CallsAfter).
//
// Begin refuses, with ErrNotVerified, a request whose chain did not pass the live order at this hop: the
// boundary stamp vouches for the request that led to it, so a hop that did not verify it signs nothing,
// and sends nothing, the handshake included. It refuses, with ErrRequirementUnmet, a call in an open session
// in which no call may be made. It also refuses an empty path, and a path that is not valid UTF-8, which has
// no binding. It refuses, too, a call it cannot stamp, and one whose entries the block would carry and the
// boundary key cannot blind: it checks both before it gives the first step, whether a session is open or not.
// A refusal comes with no exchange and nothing to send.
//
// A session no call has used for Config.IdleMs is dropped here, and so is an attested session once the
// root or the keyring the egress presents has passed its notAfter; the call then opens a new session. Only a
// call Begin gives a step for marks the session used: one it refuses sends nothing, so it keeps no session
// past the partner's idle period. A session in which no call may be made is never marked used, so it goes at
// its idle period, and the call after that asks the partner again.
func (e *Egress) Begin(
	a paztporthttp.Accepted, added []influence.Entry, path string, body []byte,
) (*Exchange, Step, error) {
	if !a.Verified || len(a.Inbound.Chain) == 0 {
		return nil, Step{}, ErrNotVerified
	}
	if path == "" {
		return nil, Step{}, errors.New("paztport boundary: can't call an empty path")
	}
	bind, err := wire.Bind("POST", path, body)
	if err != nil {
		return nil, Step{}, err
	}
	cfg := &e.cfg
	x := &Exchange{
		e: e, inbound: slices.Clone(a.Inbound.Chain), added: slices.Clone(added), path: path, body: bytes.Clone(body),
		bind: bind,
	}
	if held, names := e.held(a, added); names {
		sent, err := influence.Reduce(held, e.boundaryKey(), x.inbound[0].RID, cfg.Partner, cfg.Stamper.Svc)
		if err != nil {
			return nil, Step{}, err
		}
		// Empty, not nil, where the request holds nothing: the block still names influence, with [].
		x.names = true
		x.originals = append([]influence.Entry{}, influence.Normalise(held)...)
		x.sent = append([]influence.Entry{}, sent...)
	}
	s := e.take()
	if s != nil && !s.calls.Calls {
		return nil, Step{}, ErrRequirementUnmet
	}
	if s == nil || !s.attested {
		// No attested session is open, so the call is not about to be stamped: it is stamped with a stand-in
		// id, and the stamp dropped, so that a call that could not be stamped is refused whatever session
		// is open, and before any handshake rather than after it. Its block requires every name the egress
		// requires, the most any session allows, so that no session's block can be refused where this one
		// passed.
		if _, err := x.sign(placeholderID, cfg.Requirement.Extensions()); err != nil {
			return nil, Step{}, err
		}
	}
	if s != nil {
		x.sess = s
		step, err := x.call()
		if err != nil {
			return nil, Step{}, err
		}
		// Only now is the call about to go, so only now is the session used: a call refused before this
		// sent nothing the partner saw, so it must not keep the session past the partner's idle period.
		e.used(s)
		x.phase = phaseCall
		return x, step, nil
	}
	step, err := x.handshake(&cfg.Root)
	if err != nil {
		return nil, Step{}, err
	}
	return x, step, nil
}

// Answer takes the partner's answer, its status and body whole, to the step last given, and returns the
// next step to send and true, or false when the exchange has ended and Result gives its outcome. In order:
//
//   - the full handshake's answer opens the session when it is a 200 whose body the client's check
//     (session.CheckAndReadReply, against Config.PartnerPolicyKey and Config.Partner, at Config.Now, with
//     Config.Requirement) finds genuine: attested or unsafe as it says, or attested where the reply fails
//     only step 5, EXTENSION_REQUIRED, which is sound and so is not replaced. Any other answer may mean the
//     partner opened a session this side cannot use, so the next step is the replacement, the same request
//     with no root and a fresh nonce;
//   - the replacement's answer opens an unsafe session when it is a 200 whose body reads as a reply,
//     whatever status the reply gives, since nothing is signed or carried in it; any other answer ends
//     the exchange Failed, with nothing of the call sent;
//   - a reply's sess becomes the call's X-Path-Session only when it has the form every session id has,
//     canonical base64url of 32 bytes; any other ends the exchange Failed;
//   - what calls the session allows is Config.Requirement.CallsAfter's, given the full handshake's check, ""
//     where no reply was checked, and the listing of the reply checked; the replacement's own reply is never
//     checked, so it lists nothing. A session in which no call may be made is kept, so that the calls after
//     it within the idle period are refused too, and the exchange ends Failed with ErrRequirementUnmet,
//     nothing of the call sent;
//   - the call's answer ends the exchange. A 403 whose body is exactly the wire bytes of the refusal
//     {"reason":"SESSION_UNKNOWN"} means the partner no longer knows the session, and one of
//     {"reason":"POLICY_EXPIRED"} that it refuses every call in it, the egress's own root or keyring having
//     expired: either drops the session the call was made in, and the next call opens a new one; the refused
//     call is not retried, since it may have changed something. Any other answer keeps the session.
//
// Answer never panics on any status or body. Its error is ErrRequirementUnmet for a session that does not
// meet the requirement, and the error of a call that, though Begin found it could be stamped, cannot be in the
// session just opened, such as one whose stamper's clock has left the range a stamp holds: both end the
// exchange Failed. It errs, too, for an exchange that has ended or was not begun by Begin, and changes nothing.
func (x *Exchange) Answer(status int, body []byte) (Step, bool, error) {
	if x.e == nil {
		return Step{}, false, errNotBegun
	}
	switch x.phase {
	case phaseFull:
		if status == 200 {
			cfg := &x.e.cfg
			check, reply := session.CheckAndReadReply(body, x.req, cfg.PartnerPolicyKey, cfg.Partner, cfg.Now(),
				cfg.Requirement)
			switch check {
			case session.Attested, session.Unsafe, session.ExtensionRequired:
				// Step 5 runs only on a reply step 4 attested, so an EXTENSION_REQUIRED session is attested.
				return x.open(reply.Sess, check != session.Unsafe, cfg.Requirement.CallsAfter(check, reply.Extensions))
			}
			x.first = check
		}
		return x.next(x.handshake(nil))
	case phaseReplacement:
		if status != 200 {
			return x.fail()
		}
		// Trusted for its id alone, as unsafe: nothing is signed or carried in it.
		reply, err := session.ParseReply(body)
		if err != nil {
			return x.fail()
		}
		return x.open(reply.Sess, false, x.e.cfg.Requirement.CallsAfter(x.first, nil))
	case phaseCall:
		return x.finish(status, body)
	default:
		return Step{}, false, errFinished
	}
}

// NoAnswer says the handshake last given (a Step whose Handshake is true) had no answer: it was not sent,
// or nothing came back within the embedder's timeout. It is taken as an answer this side cannot use, with no
// reply checked: the full handshake is followed by the replacement, and the replacement ends the exchange
// Failed.
//
// On a call it returns ErrCallUnanswered and leaves the exchange as it is: an unanswered call ends nothing,
// so the embedder abandons the exchange. What the request added is still what it passed to Begin, and the
// session is kept.
func (x *Exchange) NoAnswer() (Step, bool, error) {
	if x.e == nil {
		return Step{}, false, errNotBegun
	}
	switch x.phase {
	case phaseFull:
		return x.next(x.handshake(nil))
	case phaseReplacement:
		return x.fail()
	case phaseCall:
		return Step{}, false, ErrCallUnanswered
	default:
		return Step{}, false, errFinished
	}
}

// Result returns the exchange's outcome, and true once it has ended; until then, the zero Outcome and
// false. Each Outcome it returns has its own Influence and Body.
func (x *Exchange) Result() (Outcome, bool) {
	if x.phase != phaseDone {
		return Outcome{}, false
	}
	out := x.outcome
	out.Influence, out.Body = slices.Clone(out.Influence), bytes.Clone(out.Body)
	return out, true
}

// handshake returns the step that sends a handshake presenting root, the egress's own or nil for the
// replacement, with the egress's policy key, its keyring and a fresh nonce.
func (x *Exchange) handshake(root *policy.Root) (Step, error) {
	cfg := &x.e.cfg
	req := session.NewRequest(root, cfg.PolicyKey, cfg.Keyring, session.NewNonce())
	b, err := req.Wire()
	if err != nil {
		return Step{}, err
	}
	x.req = req
	if root == nil {
		x.phase = phaseReplacement
	}
	return Step{Handshake: true, Path: wire.SessionPath, Body: b, Headers: []wire.Header{contentType}}, nil
}

// next returns the step a phase change gave, or ends the exchange Failed on its error.
func (x *Exchange) next(step Step, err error) (Step, bool, error) {
	if err != nil {
		x.end()
		return Step{}, false, err
	}
	return step, true, nil
}

// open opens the session sess, attested or unsafe, in which calls may be made, and returns the call; a sess not
// in a session id's form ends the exchange Failed. A session in which no call may be made is opened all the
// same, so that the calls after it are refused until its idle period ends, and the exchange ends Failed with
// ErrRequirementUnmet.
func (x *Exchange) open(sess string, attested bool, calls session.Calls) (Step, bool, error) {
	if !isSessionID(sess) {
		return x.fail()
	}
	x.sess = x.e.install(sess, attested, calls)
	if !calls.Calls {
		x.end()
		return Step{}, false, ErrRequirementUnmet
	}
	x.phase = phaseCall
	return x.next(x.call())
}

// held returns what the request holds under influence, the entries a handed on and then added, and true, when
// the boundary block names influence: the egress acts on it, a's hand-over is verified, and every stamp's block
// names it with items that read. Otherwise it returns false and the block names nothing. A hand-over from
// settings that do not act on influence says nothing of what the blocks name, so it counts as not naming it.
func (e *Egress) held(a paztporthttp.Accepted, added []influence.Entry) ([]influence.Entry, bool) {
	if !e.cfg.Extensions.ActsOnName(influence.Name) || a.HandOver == nil || !a.HandOver.Verified() {
		return nil, false
	}
	stamps, ok := a.HandOver.Under(influence.Name)
	if !ok {
		return nil, false
	}
	// A receiver that acts on influence refuses a request holding an item that does not read, so none gets
	// here; were one here, the block would name nothing.
	read := influence.ReadRequest(stamps)
	if !read.Reads() || !read.EveryStampNames {
		return nil, false
	}
	return slices.Concat(read.Entries, added), true
}

// sign returns the boundary block for a call in the session sess whose block requires requires, its token for
// X-Path-Extensions, and the boundary stamp's chain and proof, signed over the block. The token is encoded
// before the stamp is signed, so a block past the wire limit is refused with nothing signed.
func (x *Exchange) sign(sess string, requires []string) (stamped, error) {
	cfg := &x.e.cfg
	var block stamp.Block
	var err error
	if x.names {
		block, err = influence.RequestBlock(x.sent, requires)
	} else {
		block, err = stamp.NewBlock(nil, requires)
	}
	if err != nil {
		return stamped{}, err
	}
	blocks, err := wire.EncodeBlocks(stamp.Blocks{block})
	if err != nil {
		return stamped{}, err
	}
	chain, proof, err := cfg.Stamper.Boundary(x.inbound, sess, cfg.Partner, x.bind, block, x.e.bundle)
	if err != nil {
		return stamped{}, err
	}
	return stamped{chain: chain, proof: proof, blocks: blocks}, nil
}

// stamped is a boundary stamp's chain and proof, and the token of the block it commits to.
type stamped struct {
	chain  stamp.Chain
	proof  *policy.Proof
	blocks string
}

// call returns the call's step in the exchange's session. In an attested session it signs the boundary
// stamp over the request and the boundary block, and carries the stamp with the route's proof and the block;
// in an unsafe one it signs nothing and carries the session id alone (sessions.md, Between organisations,
// step 5).
func (x *Exchange) call() (Step, error) {
	step := Step{
		Path: x.path, Body: x.body,
		Headers: []wire.Header{contentType, {Name: wire.Session, Value: x.sess.id}},
	}
	if !x.sess.attested {
		return step, nil
	}
	s, err := x.sign(x.sess.id, x.sess.calls.Requires)
	if err != nil {
		return Step{}, err
	}
	tok, err := wire.EncodeChain(s.chain)
	if err != nil {
		return Step{}, err
	}
	step.Headers = append(step.Headers, wire.Header{Name: wire.Chain, Value: tok})
	if s.proof != nil {
		if tok, err = wire.EncodeProof(*s.proof); err != nil {
			return Step{}, err
		}
		step.Headers = append(step.Headers, wire.Header{Name: wire.Proof, Value: tok})
	}
	step.Headers = append(step.Headers, wire.Header{Name: wire.Extensions, Value: s.blocks})
	if x.names {
		step.Originals, step.Sent = slices.Clone(x.originals), slices.Clone(x.sent)
	}
	return step, nil
}

// finish ends the exchange with the partner's answer to the call, and drops the call's session when the
// answer is the refusal SESSION_UNKNOWN or POLICY_EXPIRED.
func (x *Exchange) finish(status int, body []byte) (Step, bool, error) {
	answer := influence.Entry{
		Class: influence.LocalUntrusted, Src: "http:" + x.e.cfg.Partner, H: wire.ResultHash(status, body),
	}
	x.outcome = Outcome{
		Status: status, Body: bytes.Clone(body), Attested: x.sess.attested,
		Influence: slices.Concat(x.added, []influence.Entry{answer}),
	}
	x.phase = phaseDone
	if status == 403 {
		if r := refusalReason(body); r == reason.SessionUnknown || r == reason.PolicyExpired {
			x.e.drop(x.sess)
		}
	}
	return Step{}, false, nil
}

// end ends the exchange Failed: nothing of the call was sent.
func (x *Exchange) end() {
	x.outcome = Outcome{Influence: slices.Clone(x.added), Failed: true}
	x.phase = phaseDone
}

// fail ends the exchange Failed and says it has ended.
func (x *Exchange) fail() (Step, bool, error) {
	x.end()
	return Step{}, false, nil
}

// take returns the session open with the partner, or nil when none is. A session no call has used for IdleMs is
// dropped first, and so is an attested session once the egress's own root or keyring has passed its notAfter,
// since the partner would refuse every call in it as POLICY_EXPIRED. take does not mark the session used: Begin
// does, once the call's step is made, so that a call refused after take sends nothing and uses nothing. A session
// in which no call may be made is used by no call, so it goes at its idle period and the partner is asked again,
// which may by then meet the requirement.
func (e *Egress) take() *partnerSession {
	now := e.cfg.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.current
	if s == nil {
		return nil
	}
	expired := s.attested && now > min(e.cfg.Root.NotAfter, e.cfg.Keyring.NotAfter)
	if expired || !exact.AtMost(now, s.lastUsed, e.cfg.IdleMs-1) {
		e.current = nil
		return nil
	}
	return s
}

// used marks s used now, by a call about to go in it. s may have been dropped or replaced since the call found
// it; marking it then changes nothing the egress reads.
func (e *Egress) used(s *partnerSession) {
	now := e.cfg.Now()
	e.mu.Lock()
	defer e.mu.Unlock()
	// A clock read earlier, by a call that took the lock later, never moves the time back.
	s.lastUsed = max(s.lastUsed, now)
}

// install makes the session id, attested or not and allowing calls, the one open with the partner, opened now,
// and returns it.
func (e *Egress) install(id string, attested bool, calls session.Calls) *partnerSession {
	s := &partnerSession{id: id, attested: attested, calls: calls, lastUsed: e.cfg.Now()}
	e.mu.Lock()
	e.current = s
	e.mu.Unlock()
	return s
}

// drop drops s when it is still the session open with the partner, and leaves alone one opened since.
func (e *Egress) drop(s *partnerSession) {
	e.mu.Lock()
	if e.current == s {
		e.current = nil
	}
	e.mu.Unlock()
}

// isSessionID reports whether id has a session id's form: canonical base64url of 32 bytes.
func isSessionID(id string) bool {
	b, err := b64.Decode(id)
	return err == nil && len(b) == sha256.Size
}

// refusalReason returns the code of a refusal body, read as wire bytes as {"reason":"<code>"} and nothing
// more, or "" for any other body, which gives no reason.
func refusalReason(body []byte) reason.Code {
	v, err := json.ReadWire(body)
	if err != nil || json.Exactly(v, []string{"reason"}, nil) != nil {
		return ""
	}
	s, err := json.String(v, "reason")
	if err != nil {
		return ""
	}
	return reason.Code(s)
}
