// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"github.com/dumbsly/paztport/poc-sdks/go/intent"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// MaxBody is the most bytes of a request or a response body a service reads. A stamp binds a body whole, so
// a longer one is refused, never cut short.
const MaxBody = 1 << 20

// Hop is one service's side of Paztport, made by [Load]. It is safe for concurrent use.
type Hop struct {
	service   string
	intent    bool
	verifier  *verify.Verifier
	stamper   *stamp.Stamper         // nil at an origin, which attests nothing
	table     *policy.OperationTable // the service's own operations; nil at an origin
	caller    *paztporthttp.Caller
	identity  Identity
	addresses map[string]string
	clients   map[string]*http.Client // one for each service called, which checks that service's certificate
	log       *slog.Logger

	demo bool
	mu   sync.Mutex
	in   *Captured // the last request received, kept only where demo
	out  *Captured // the last call sent, kept only where demo
}

// ServerTLS returns the TLS settings of the service's mesh listener: mutual TLS under the mesh's CA.
func (h *Hop) ServerTLS() *tls.Config {
	return h.identity.Server()
}

// Request is a verified request, as an operation is handed it.
type Request struct {
	// Body is the body the last stamp binds.
	Body []byte
	// Inbound is the chain and blocks the request carried, which the operation's own calls stamp onto.
	Inbound paztporthttp.Inbound
	// Facts are the facts the origin stated, from the verified hand-over; none at a service that does not act
	// on intent, or where the origin stated none.
	Facts intent.Facts
}

// Answer is an operation's answer: a status and a JSON body, or no body.
type Answer struct {
	Status int
	Body   []byte
	// Refused is the code under which an operation that refuses its request is logged, such as INTENT_DENIED;
	// "" for an answer that is no refusal. It is for the operator's log and is never sent.
	Refused string
}

// Denied is the answer of an operation that compared its request with the origin's facts and found a
// difference: 403 {"reason":"INTENT_DENIED"}. It is the operation's own answer, so it is attested as any other.
func Denied() Answer {
	refusal := paztporthttp.Refusal(http.StatusForbidden, reason.IntentDenied)
	return Answer{Status: refusal.Status, Body: refusal.Body, Refused: string(reason.IntentDenied)}
}

// Operation is one operation of the service's table, as the service implements it.
type Operation struct {
	// Needs are the names of the facts the operation requires of the origin. They are the program's, beside
	// the code that compares them, never the request's.
	Needs []string
	// Serve runs the operation on a request that verified and states every fact in Needs.
	Serve func(ctx context.Context, r Request) Answer
}

// Handler returns the service's HTTP handler: the operation table is its router, so the operation a request is
// verified for is the one that runs. It refuses a set of operations that is not exactly the table's, an
// operation that needs facts at a service that does not act on intent, and an origin, which has no table.
func (h *Hop) Handler(ops map[string]Operation) (http.Handler, error) {
	if h.table == nil {
		return nil, fmt.Errorf("mesh: %s is an origin and serves no operation", h.service)
	}
	if len(ops) != len(h.table.Operations) {
		return nil, fmt.Errorf("mesh: %s implements %d operations and its table names %d", h.service, len(ops),
			len(h.table.Operations))
	}
	for _, o := range h.table.Operations {
		op, ok := ops[o.Name]
		if !ok || op.Serve == nil {
			return nil, fmt.Errorf("mesh: %s does not implement its operation %s", h.service, o.Name)
		}
		if len(op.Needs) > 0 && !h.intent {
			return nil, fmt.Errorf("mesh: the operation %s needs facts, but %s does not act on intent", o.Name, h.service)
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.serve(w, r, ops)
	}), nil
}

// serve verifies one request for the operation the table matches it to, as sent by the peer its client
// certificate names, runs that operation and attests its answer. A request no operation matches is answered 404
// before anything is verified.
func (h *Hop) serve(w http.ResponseWriter, r *http.Request, ops map[string]Operation) {
	// The table matches, and the stamp binds, the target as it was sent, nothing decoded.
	path, query, _ := strings.Cut(r.RequestURI, "?")
	name, ok := h.table.Match(r.Method, path, query)
	if !ok {
		http.NotFound(w, r)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	receiver := paztporthttp.Receiver{Name: h.service + "#" + name, Verifier: h.verifier, Stamper: h.stamper,
		Operations: h.table}
	req := paztporthttp.NewInboundRequest(r.Method, r.RequestURI, body, r.Header.Values)
	peer := peerOf(r)
	accepted := receiver.Accept(r.Context(), req, &peer, paztporthttp.ModeEnforce)
	if accepted.Refusal != nil {
		h.refused(name, accepted)
		Write(w, Answer{Status: accepted.Refusal.Status, Body: accepted.Refusal.Body})
		return
	}
	if h.demo {
		h.capture(&h.in, h.service, r.Method, r.RequestURI, body, req.Chain, req.Proof, req.Extensions)
	}
	op := ops[name]
	request := Request{Body: body, Inbound: accepted.Inbound}
	if h.intent {
		// Checks P1 and P2 (intent.md, The receiver's part), before the operation runs. Their refusals stand in
		// place of the operation's answer, so they are not attested. Under enforce a request that is not refused
		// has verified, so there is a hand-over.
		under, _ := accepted.HandOver.Under(intent.Name)
		read := intent.ReadRequest(under)
		code := reason.IntentMismatch
		if read.Reads() {
			code = intent.Require(accepted.HandOver, op.Needs)
		}
		if code != reason.OK {
			status := http.StatusForbidden
			if code == reason.IntentMismatch {
				status = http.StatusBadRequest
			}
			h.log.Info("refused", "service", h.service, "operation", name, "reason", string(code), "peer", peer.Svc)
			refusal := paztporthttp.Refusal(status, code)
			Write(w, Answer{Status: refusal.Status, Body: refusal.Body})
			return
		}
		request.Facts = read.Facts
	}
	answer := op.Serve(r.Context(), request)
	if answer.Refused != "" {
		h.log.Info("refused", "service", h.service, "operation", name, "reason", answer.Refused, "peer", peer.Svc)
	}
	header, attested, err := accepted.Attest(answer.Status, answer.Body, nil)
	if err != nil {
		h.log.Error("the answer could not be attested", "service", h.service, "operation", name)
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	if attested {
		w.Header().Set(wire.Response, header)
	}
	Write(w, answer)
}

// refused logs a request verification refused: the code and the suspect, which with a peer is the peer. It
// logs nothing the request carries, which is its sender's to choose.
func (h *Hop) refused(operation string, a paztporthttp.Accepted) {
	if a.Result == nil {
		h.log.Error("the nonce cache could not answer", "service", h.service, "operation", operation)
		return
	}
	h.log.Info("refused", "service", h.service, "operation", operation, "reason", string(a.Result.Reason),
		"suspect", a.Result.SuspectSvc)
}

// Write sends a to w, its body as JSON when it has one.
func Write(w http.ResponseWriter, a Answer) {
	if len(a.Body) > 0 {
		w.Header().Set("Content-Type", wire.ContentType)
	}
	w.WriteHeader(a.Status)
	_, _ = w.Write(a.Body)
}

// Reply is the response to a call.
type Reply struct {
	Status int
	Body   []byte
	// Attested reports whether the receiver's response stamp verified against the call sent: the receiver
	// verified the call and this is its operation's answer. A refusal is never attested, and nor is an answer
	// changed on the way back.
	Attested bool
}

// Call makes a call of this service's own to the service named, after the request in carries: the zero Inbound
// at an origin, and at any other service the Inbound of the request being served. target is the request target,
// which names the receiver's operation through its table.
func (h *Hop) Call(
	ctx context.Context, in paztporthttp.Inbound, service, method, target string, body []byte,
) (Reply, error) {
	return h.send(ctx, service, method, target, body, func() (paztporthttp.Outbound, error) {
		return h.caller.Stamp(method, target, service, body, in, nil)
	})
}

// CallStating starts a request tree whose origin states facts: the call's stamp commits to them, and every
// later hop carries them unchanged to the receivers that require them. Only an origin that acts on intent can.
func (h *Hop) CallStating(
	ctx context.Context, facts intent.Facts, service, method, target string, body []byte,
) (Reply, error) {
	return h.send(ctx, service, method, target, body, func() (paztporthttp.Outbound, error) {
		return h.caller.StampWithFacts(method, target, service, body, nil, facts)
	})
}

// send stamps a call with sign, sends it and checks its response.
func (h *Hop) send(
	ctx context.Context, service, method, target string, body []byte, sign func() (paztporthttp.Outbound, error),
) (Reply, error) {
	base, ok := h.addresses[service]
	if !ok || h.clients[service] == nil {
		return Reply{}, fmt.Errorf("mesh: %s has no address for %s", h.service, service)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+target, bytes.NewReader(body))
	if err != nil {
		return Reply{}, fmt.Errorf("mesh: the call to %s can't be built", service)
	}
	// The stamp binds the target as it goes on the wire, so one the client would rewrite is not sent.
	if req.URL.RequestURI() != target {
		return Reply{}, fmt.Errorf("mesh: the call to %s would not be sent to the target it is stamped for", service)
	}
	out, err := sign()
	if err != nil {
		return Reply{}, err
	}
	for _, header := range out.Headers {
		req.Header.Set(header.Name, header.Value)
	}
	if len(body) > 0 {
		req.Header.Set("Content-Type", wire.ContentType)
	}
	if h.demo {
		h.capture(&h.out, service, method, target, body, req.Header.Get(wire.Chain), req.Header.Get(wire.Proof),
			req.Header.Get(wire.Extensions))
	}
	resp, err := h.clients[service].Do(req)
	if err != nil {
		return Reply{}, fmt.Errorf("mesh: the call to %s failed: %w", service, err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody+1))
	if err != nil {
		return Reply{}, fmt.Errorf("mesh: the response of %s could not be read: %w", service, err)
	}
	if len(answer) > MaxBody {
		return Reply{}, fmt.Errorf("mesh: the response of %s is over %d bytes", service, MaxBody)
	}
	received, err := h.caller.Check(ctx, out, resp.Header.Get(wire.Response), resp.StatusCode, answer)
	if err != nil {
		return Reply{}, errors.New("mesh: the nonce cache could not answer for a response")
	}
	return Reply{Status: resp.StatusCode, Body: answer,
		Attested: received.Check != nil && received.Check.Result.OK()}, nil
}

// newRID returns a new request id: 128 bits from crypto/rand, in hex.
func newRID() string {
	var b [16]byte
	// Read never returns an error: it crashes the program if the system's source fails.
	rand.Read(b[:])
	return fmt.Sprintf("%x", b)
}
