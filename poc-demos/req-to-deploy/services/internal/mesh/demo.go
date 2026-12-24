// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package mesh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
)

// Captured is one stamped request as it went over the wire: what an attacker who could read a service's memory,
// or its traffic before TLS, would hold. The demo's endpoints hand it out so that an attack can be staged with a
// genuine request and no network sniffer. A hop keeps one only where its Config's Demo is set.
type Captured struct {
	// Service is the service the request was sent to.
	Service string `json:"service"`
	Method  string `json:"method"`
	Target  string `json:"target"`
	// Body is the body, which the services send as JSON text.
	Body string `json:"body"`
	// Chain, Proof and Extensions are the values of the request's X-Path-Chain, X-Path-Proof and
	// X-Path-Extensions headers.
	Chain      string `json:"chain"`
	Proof      string `json:"proof"`
	Extensions string `json:"extensions"`
}

// capture keeps a request in slot, the last received or the last sent.
func (h *Hop) capture(slot **Captured, service, method, target string, body []byte, chain, proof, extensions string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	*slot = &Captured{Service: service, Method: method, Target: target, Body: string(body), Chain: chain,
		Proof: proof, Extensions: extensions}
}

// LastReceived returns the last request the service verified, and whether it has kept one.
func (h *Hop) LastReceived() (Captured, bool) {
	return h.last(&h.in)
}

// LastSent returns the last call the service sent, and whether it has kept one.
func (h *Hop) LastSent() (Captured, bool) {
	return h.last(&h.out)
}

func (h *Hop) last(slot **Captured) (Captured, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if *slot == nil {
		return Captured{}, false
	}
	return **slot, true
}

// Resend sends the last call the service sent once more, unchanged, over the service's own TLS identity: the
// duplicate a retry or a fault would make. It returns the receiver's answer, unchecked.
func (h *Hop) Resend(ctx context.Context) (Answer, error) {
	sent, ok := h.LastSent()
	if !ok {
		return Answer{}, errors.New("mesh: no call has been sent yet")
	}
	return sent.Send(ctx, h.clients[sent.Service], h.addresses[sent.Service])
}

// Send sends the captured request to the service at base over client, exactly as it was captured, and returns
// the answer.
func (c Captured) Send(ctx context.Context, client *http.Client, base string) (Answer, error) {
	req, err := http.NewRequestWithContext(ctx, c.Method, base+c.Target, bytes.NewReader([]byte(c.Body)))
	if err != nil {
		return Answer{}, errors.New("mesh: the captured request can't be built")
	}
	for name, value := range map[string]string{wire.Chain: c.Chain, wire.Proof: c.Proof, wire.Extensions: c.Extensions} {
		if value != "" {
			req.Header.Set(name, value)
		}
	}
	if c.Body != "" {
		req.Header.Set("Content-Type", wire.ContentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return Answer{}, fmt.Errorf("mesh: the request got no answer: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxBody))
	if err != nil {
		return Answer{}, fmt.Errorf("mesh: the answer could not be read: %w", err)
	}
	return Answer{Status: resp.StatusCode, Body: body}, nil
}
