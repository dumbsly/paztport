// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package webhook is the service GitHub's webhooks are delivered to, and an origin: GitHub cannot stamp, so
// this is where a push becomes a request tree. It believes a delivery only by GitHub's own signature over the
// body, made with the secret the two share, and only then calls ci to build the commit pushed. A delivery
// without that signature starts nothing.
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

	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
)

// Role is the service's part in the mesh.
var Role = mesh.Role{Service: "webhook", Origin: true, Calls: []string{"ci"}}

// SignatureHeader is the header GitHub signs a delivery in: "sha256=" and the hex of the HMAC-SHA256 of the
// body under the webhook's secret.
const SignatureHeader = "X-Hub-Signature-256"

// push is what the service reads of a push event: the commit the branch now points to.
type push struct {
	After string `json:"after"`
}

// New returns the service's handler: POST /github takes a push event. It refuses an empty secret, under which
// anyone's delivery would verify.
func New(hop *mesh.Hop, secret []byte) (http.Handler, error) {
	if len(secret) == 0 {
		return nil, errors.New("webhook: the webhook secret is empty")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /github", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mesh.MaxBody))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		// The signature is over the bytes received, so it is checked before anything reads them as JSON.
		if !signed(secret, body, r.Header.Get(SignatureHeader)) {
			mesh.Write(w, mesh.Failed(http.StatusUnauthorized, "the delivery is not signed by GitHub"))
			return
		}
		var event push
		if err := readPush(body, &event); err != nil {
			mesh.Write(w, mesh.Failed(http.StatusBadRequest, err.Error()))
			return
		}
		build := mesh.JSON(0, map[string]string{"commit": event.After})
		reply, err := hop.Call(r.Context(), paztporthttp.Inbound{}, "ci", http.MethodPost, "/builds", build.Body)
		if err != nil || reply.Status != http.StatusCreated || !reply.Attested {
			mesh.Write(w, mesh.Failed(http.StatusBadGateway, "the build did not complete"))
			return
		}
		mesh.Write(w, mesh.Answer{Status: http.StatusAccepted, Body: reply.Body})
	})
	return mux, nil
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

// readPush reads a push event's commit. GitHub sends many more members than the one read, so unlike the
// mesh's own bodies this one is not held to a schema; the commit must be a full object id.
func readPush(body []byte, event *push) error {
	if err := json.Unmarshal(body, event); err != nil {
		return errors.New("the body is not a push event")
	}
	if !mesh.IsCommit(event.After) {
		return errors.New("the push names no commit")
	}
	return nil
}
