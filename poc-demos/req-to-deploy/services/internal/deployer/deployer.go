// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package deployer is the one service that holds the deploy credential. It has two operations. deployStaging
// is reached on the route through ci. deployProd is reached only on the route that starts at approval, and
// requires the facts a person approved: it compares the deployment it is asked for with them, and deploys
// nothing when any differs. Nor does it deploy to production an image it has not itself put on staging for the
// same commit: what a person approves must be something the build produced.
//
// The service listens for the mesh alone, over mutual TLS. Started for the demo, it also lists its deployments
// on a second, plain listener.
package deployer

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
)

// Role is the service's part in the mesh.
var Role = mesh.Role{Service: "deployer", Intent: true}

// The environments the deployer deploys to.
const (
	Staging    = "staging"
	Production = "production"
)

// The facts deployProd requires of the origin: what the person approved.
const (
	FactRequirement = "requirement"
	FactCommit      = "commit"
	FactDigest      = "digest"
	FactEnvironment = "environment"
)

// Deployment is one deployment made.
type Deployment struct {
	Environment string `json:"environment"`
	// Requirement is the requirement the deployment is for; "" on staging, which is deployed for a commit alone.
	Requirement string `json:"requirement,omitempty"`
	Commit      string `json:"commit"`
	Digest      string `json:"digest"`
	// Receipt is the HMAC-SHA256 of the deployment under the deploy credential, in hex: it stands for the call
	// a real deployer would make with the credential, and shows the credential's holder made the deployment.
	Receipt string `json:"receipt"`
}

// Service is the deployer.
type Service struct {
	hop        *mesh.Hop
	credential []byte

	mu          sync.Mutex
	deployments []Deployment
}

// New returns the deployer on hop, deploying with credential. It refuses an empty credential.
func New(hop *mesh.Hop, credential []byte) (*Service, error) {
	if len(credential) == 0 {
		return nil, errors.New("deployer: the deploy credential is empty")
	}
	return &Service{hop: hop, credential: credential}, nil
}

// Handler returns the service's HTTP handler, which serves the operations of its table.
func (s *Service) Handler() (http.Handler, error) {
	return s.hop.Handler(map[string]mesh.Operation{
		"deployStaging": {Serve: s.deployStaging},
		"deployProd": {
			Needs: []string{FactRequirement, FactCommit, FactDigest, FactEnvironment},
			Serve: s.deployProd,
		},
	})
}

// Demo returns the demo's handler: GET /demo/deployments lists the deployments made so far, receipts included
// and nothing secret. It is served on a listener of its own, apart from the mesh's.
func (s *Service) Demo() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /demo/deployments", func(w http.ResponseWriter, _ *http.Request) {
		deployments := s.Deployments()
		if deployments == nil {
			deployments = []Deployment{}
		}
		mesh.Write(w, mesh.JSON(http.StatusOK, deployments))
	})
	return mux
}

// Deployments returns the deployments made so far, in order.
func (s *Service) Deployments() []Deployment {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Deployment(nil), s.deployments...)
}

// ReceiptOf returns the receipt of d under credential.
func ReceiptOf(credential []byte, d Deployment) string {
	mac := hmac.New(sha256.New, credential)
	for _, field := range []string{d.Environment, d.Requirement, d.Commit, d.Digest} {
		mac.Write([]byte(field + "\n"))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

// staged reports whether the service has deployed the image digest to staging for commit.
func (s *Service) staged(commit, digest string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, d := range s.deployments {
		if d.Environment == Staging && d.Commit == commit && d.Digest == digest {
			return true
		}
	}
	return false
}

// deploy makes and records a deployment.
func (s *Service) deploy(d Deployment) mesh.Answer {
	d.Receipt = ReceiptOf(s.credential, d)
	s.mu.Lock()
	s.deployments = append(s.deployments, d)
	s.mu.Unlock()
	return mesh.JSON(http.StatusCreated, d)
}

// deployStaging deploys the image ci built. The route is what authorises it: no fact is required.
func (s *Service) deployStaging(_ context.Context, r mesh.Request) mesh.Answer {
	var asked struct {
		Commit string `json:"commit"`
		Digest string `json:"digest"`
	}
	if err := mesh.ReadJSON(r.Body, &asked); err != nil {
		return mesh.Failed(http.StatusBadRequest, err.Error())
	}
	if !mesh.IsCommit(asked.Commit) || !mesh.IsDigest(asked.Digest) {
		return mesh.Failed(http.StatusBadRequest, "the deployment names no commit or no image digest")
	}
	return s.deploy(Deployment{Environment: Staging, Commit: asked.Commit, Digest: asked.Digest})
}

// deployProd deploys to production what a person approved, and nothing else. The request says what the
// pipeline asks for now; the facts say what was approved, signed by approval and carried here unchanged. Each
// value asked for must be the one approved, and the environment approved must be the one this operation deploys
// to. Then the image must be one this service put on staging for the same commit, which it does only for a
// request that verified on ci's route: an approval of an image no build produced is refused, 409, though the
// request and the facts agree. The deployment is made from the values compared, never from the body's bytes.
func (s *Service) deployProd(_ context.Context, r mesh.Request) mesh.Answer {
	var asked struct {
		Requirement string `json:"requirement"`
		Commit      string `json:"commit"`
		Digest      string `json:"digest"`
		Environment string `json:"environment"`
	}
	if err := mesh.ReadJSON(r.Body, &asked); err != nil {
		return mesh.Failed(http.StatusBadRequest, err.Error())
	}
	for name, value := range map[string]string{
		FactRequirement: asked.Requirement,
		FactCommit:      asked.Commit,
		FactDigest:      asked.Digest,
		FactEnvironment: asked.Environment,
	} {
		if approved, ok := r.Facts.Str(name); !ok || approved != value {
			return mesh.Denied()
		}
	}
	if asked.Environment != Production {
		return mesh.Denied()
	}
	if !s.staged(asked.Commit, asked.Digest) {
		refusal := mesh.Failed(http.StatusConflict, "the image was not deployed to staging from a build of that commit")
		refusal.Refused = "NOT_ON_STAGING"
		return refusal
	}
	return s.deploy(Deployment{Environment: Production, Requirement: asked.Requirement, Commit: asked.Commit,
		Digest: asked.Digest})
}
