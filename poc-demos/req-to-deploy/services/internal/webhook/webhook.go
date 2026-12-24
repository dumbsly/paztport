// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package webhook is the service GitHub's webhooks are delivered to, and an origin: GitHub cannot stamp, so
// this is where a push becomes a request tree. It believes a delivery only by GitHub's own signature over the
// body, made with the secret the two share. A delivery without that signature starts nothing.
//
// A signed delivery starts a build only when it is a push to the main branch that leaves the branch pointing at
// a commit. Any other signed delivery, such as a push to another branch, a branch's deletion or another kind of
// event, is acknowledged, since GitHub expects that of a receiver, and starts nothing. Nor does a delivery the
// service has accepted before: it remembers each delivery's id and each body's signature, so a captured delivery
// sent again does not build again, under its old id or a new one.
//
// Limits. GitHub's signature covers the body alone, so the event's kind and the delivery's id, which travel in
// headers, are whatever the sender says; the checks on the body are the ones a holder of a captured delivery
// cannot get round. The memory of deliveries is this process's own: it is empty after a restart, is not shared
// between replicas, and grows for as long as the process runs. A delivery is remembered once its signature has
// verified, whether or not its build completes, so a build that failed is not retried by delivering again.
//
// GitHub holds no mesh certificate, so the endpoint is served over plain HTTP, on localhost in the demo: a limit
// of the demo, where a real deployment would put TLS in front of it. The service's own call to ci is over mutual
// TLS, as every mesh call is.
package webhook

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"

	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
)

// Role is the service's part in the mesh.
var Role = mesh.Role{Service: "webhook", Origin: true, Calls: []string{"ci"}}

// The headers GitHub sends with a delivery.
const (
	// SignatureHeader holds "sha256=" and the hex of the HMAC-SHA256 of the body under the webhook's secret.
	SignatureHeader = "X-Hub-Signature-256"
	// EventHeader names the kind of event, such as push.
	EventHeader = "X-GitHub-Event"
	// DeliveryHeader holds the delivery's id, unique to each delivery.
	DeliveryHeader = "X-GitHub-Delivery"
)

// MainRef is the one ref whose pushes are built.
const MainRef = "refs/heads/main"

// push is what the service reads of a push event: the ref pushed to, the commit it now points to, and whether
// the push deleted it.
type push struct {
	Ref     string `json:"ref"`
	After   string `json:"after"`
	Deleted bool   `json:"deleted"`
}

// service is the webhook's state: its hop, its secret and the deliveries it has accepted.
type service struct {
	hop    *mesh.Hop
	secret []byte

	mu   sync.Mutex
	seen map[string]bool // each accepted delivery's id, and each accepted body's signature
}

// New returns the service's handler: POST /github takes a delivery. A push to main that is built is answered
// 202 with the build, {"commit":"...","digest":"..."}; a signed delivery that is not built is answered 200
// {"ignored":"<why>"}. It refuses an empty secret, under which anyone's delivery would verify.
func New(hop *mesh.Hop, secret []byte) (http.Handler, error) {
	if len(secret) == 0 {
		return nil, errors.New("webhook: the webhook secret is empty")
	}
	s := &service{hop: hop, secret: secret, seen: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /github", s.deliver)
	return mux, nil
}

// deliver takes one delivery.
func (s *service) deliver(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mesh.MaxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	// The signature is over the bytes received, so it is checked before anything reads them as JSON.
	signature := r.Header.Get(SignatureHeader)
	if !signed(s.secret, body, signature) {
		mesh.Write(w, mesh.Failed(http.StatusUnauthorized, "the delivery is not signed by GitHub"))
		return
	}
	id := r.Header.Get(DeliveryHeader)
	if id == "" {
		mesh.Write(w, mesh.Failed(http.StatusBadRequest, "the delivery has no id"))
		return
	}
	if !s.first("id "+id, "body "+strings.ToLower(signature)) {
		mesh.Write(w, ignored("the delivery was accepted before"))
		return
	}
	if r.Header.Get(EventHeader) != "push" {
		mesh.Write(w, ignored("the event is not a push"))
		return
	}
	var event push
	if err := json.Unmarshal(body, &event); err != nil {
		mesh.Write(w, mesh.Failed(http.StatusBadRequest, "the body is not a push event"))
		return
	}
	switch {
	case event.Ref != MainRef:
		mesh.Write(w, ignored("the push is not to the main branch"))
		return
	case event.Deleted || event.After != "" && strings.Trim(event.After, "0") == "":
		mesh.Write(w, ignored("the push deletes the branch"))
		return
	case !mesh.IsCommit(event.After):
		mesh.Write(w, mesh.Failed(http.StatusBadRequest, "the push names no commit"))
		return
	}
	build := mesh.JSON(0, map[string]string{"commit": event.After})
	reply, err := s.hop.Call(r.Context(), paztporthttp.Inbound{}, "ci", http.MethodPost, "/builds", build.Body)
	if err != nil || reply.Status != http.StatusCreated || !reply.Attested {
		mesh.Write(w, mesh.Failed(http.StatusBadGateway, "the build did not complete"))
		return
	}
	mesh.Write(w, mesh.Answer{Status: http.StatusAccepted, Body: reply.Body})
}

// ignored is the answer to a signed delivery that starts nothing: 200 {"ignored":"<why>"}.
func ignored(why string) mesh.Answer {
	return mesh.JSON(http.StatusOK, map[string]string{"ignored": why})
}

// first remembers keys and reports whether none of them was remembered before. Either way all are remembered
// after, in one step, so of two deliveries that share a key at most one is accepted.
func (s *service) first(keys ...string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	fresh := true
	for _, key := range keys {
		if s.seen[key] {
			fresh = false
		}
		s.seen[key] = true
	}
	return fresh
}

// signed reports whether header is GitHub's signature of body under secret, compared in constant time.
func signed(secret, body []byte, header string) bool {
	text, ok := strings.CutPrefix(header, "sha256=")
	if !ok {
		return false
	}
	given, err := hex.DecodeString(text)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	mac.Write(body)
	return hmac.Equal(given, mac.Sum(nil))
}
