// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package ci is the build service. Its one operation, build, is reached only on the route that starts at
// webhook. It builds the commit it is sent and asks the deployer to put the image on staging, the one
// deployment its route allows it.
//
// The service listens for the mesh alone, over mutual TLS. Started for the demo, it also serves, on a second,
// plain listener, its builds and the last request it received, which the demo's stolen-key attack starts from.
package ci

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"sync"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
)

// Role is the service's part in the mesh.
var Role = mesh.Role{Service: "ci", Calls: []string{"deployer"}}

// Build is one build: a commit and the digest of the image built from it.
type Build struct {
	Commit string `json:"commit"`
	Digest string `json:"digest"`
}

// Service is the build service.
type Service struct {
	hop *mesh.Hop

	mu     sync.Mutex
	builds []Build
}

// New returns the build service on hop.
func New(hop *mesh.Hop) *Service {
	return &Service{hop: hop}
}

// Handler returns the service's HTTP handler, which serves the operations of its table.
func (s *Service) Handler() (http.Handler, error) {
	return s.hop.Handler(map[string]mesh.Operation{"build": {Serve: s.build}})
}

// Demo returns the demo's handler, served on a listener of its own, apart from the mesh's:
//
//	GET /demo/builds        the builds made so far
//	GET /demo/last-request  the last request the service verified, as it arrived; 404 before the first
func (s *Service) Demo() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /demo/builds", func(w http.ResponseWriter, _ *http.Request) {
		builds := s.Builds()
		if builds == nil {
			builds = []Build{}
		}
		mesh.Write(w, mesh.JSON(http.StatusOK, builds))
	})
	mux.HandleFunc("GET /demo/last-request", func(w http.ResponseWriter, _ *http.Request) {
		received, ok := s.hop.LastReceived()
		if !ok {
			mesh.Write(w, mesh.Failed(http.StatusNotFound, "no request has been received yet"))
			return
		}
		mesh.Write(w, mesh.JSON(http.StatusOK, received))
	})
	return mux
}

// Builds returns the builds made so far, in order.
func (s *Service) Builds() []Build {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Build(nil), s.builds...)
}

// DigestOf returns the digest of the image built from commit. The build is a stand-in, so the digest is a
// hash of the commit id: the same commit always gives the same image.
func DigestOf(commit string) string {
	sum := sha256.Sum256([]byte("image\n" + commit))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// build builds the commit the request names, then has the deployer put the image on staging, carrying the
// request's chain on so that the deployer sees the route webhook, ci, deployer.
func (s *Service) build(ctx context.Context, r mesh.Request) mesh.Answer {
	var asked struct {
		Commit string `json:"commit"`
	}
	if err := mesh.ReadJSON(r.Body, &asked); err != nil {
		return mesh.Failed(http.StatusBadRequest, err.Error())
	}
	if !mesh.IsCommit(asked.Commit) {
		return mesh.Failed(http.StatusBadRequest, "the commit is not a full object id")
	}
	built := Build{Commit: asked.Commit, Digest: DigestOf(asked.Commit)}
	s.mu.Lock()
	s.builds = append(s.builds, built)
	s.mu.Unlock()

	reply, err := s.hop.Call(ctx, r.Inbound, "deployer", http.MethodPost, "/deployments/staging",
		mesh.JSON(0, built).Body)
	if err != nil || reply.Status != http.StatusCreated || !reply.Attested {
		return mesh.Failed(http.StatusBadGateway, "the image was built but not deployed to staging")
	}
	return mesh.JSON(http.StatusCreated, built)
}
