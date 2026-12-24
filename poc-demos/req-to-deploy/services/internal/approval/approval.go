// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package approval is the service the hosted pipeline's environment check calls, and an origin. The pipeline
// cannot stamp and is not trusted: it runs whatever its definition says, and an agent can change that. So a
// production deployment starts here, as a request tree whose facts are what a person approved.
//
// The pipeline opens a check for the deployment it wants. A person approves the check, and the service records
// what the check asked for at that moment as what was approved. The pipeline then asks for the deployment to be
// carried out, saying again what to deploy. The service passes on what the pipeline asks for now as the body of
// its call to the deployer, and states what was approved as the facts. It does not compare the two itself: the
// deployer, which holds the credential, does.
//
// The pipeline and the person's browser hold no mesh certificate, so the three endpoints are served over plain
// HTTP, on a listener apart from the mesh, and none is authenticated: a limit of the demo. A real service would
// know the pipeline by its identity and the person by their sign-in. The service's own calls to the deployer are
// over mutual TLS, as every mesh call is.
//
// Started for the demo, the service also serves, on another listener, the last call it sent and an endpoint that
// sends it again, which the demo's duplicate and wrong-peer attacks start from.
package approval

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"sync"

	"github.com/dumbsly/paztport/poc-sdks/go/intent"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
)

// Role is the service's part in the mesh.
var Role = mesh.Role{Service: "approval", Origin: true, Calls: []string{"deployer"}, Intent: true}

// Deploy is a production deployment as the pipeline describes it, and as a person approves it.
type Deploy struct {
	Requirement string `json:"requirement"`
	Commit      string `json:"commit"`
	Digest      string `json:"digest"`
	Environment string `json:"environment"`
}

// The states of a check.
const (
	pending   = "pending"
	approved  = "approved"
	deploying = "deploying"
	deployed  = "deployed"
	// unknown is a check whose deployment was sent and whose outcome the service does not know: the deployer
	// may have deployed. It stays closed until a person has looked, which this demo gives no endpoint for.
	unknown = "unknown"
)

// The outcomes of sending a deployment.
const (
	made    = iota // the deployer deployed, and its answer verified
	refused        // the deployer answered that it did not deploy
	unclear        // no answer came, or one that does not say
)

// check is one check: what it asks for, its state and, once a person approved it, what they approved.
type check struct {
	asked    Deploy
	state    string
	approved Deploy
}

// Service is the approval service.
type Service struct {
	hop *mesh.Hop

	mu     sync.Mutex
	checks map[string]*check
}

// New returns the approval service on hop.
func New(hop *mesh.Hop) *Service {
	return &Service{hop: hop, checks: map[string]*check{}}
}

// Handler returns the service's HTTP handler:
//
//	POST /checks               the pipeline opens a check for a deployment; answers 201 {"id":"..."}
//	POST /checks/{id}/approve  a person approves the check
//	POST /checks/{id}/deploy   the pipeline asks for the deployment, described again in the body
func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /checks", s.open)
	mux.HandleFunc("POST /checks/{id}/approve", s.approve)
	mux.HandleFunc("POST /checks/{id}/deploy", s.deploy)
	return mux
}

// Demo returns the demo's handler, served on a listener of its own:
//
//	GET  /demo/last-request  the last call the service sent the deployer, as it went; 404 before the first
//	POST /demo/resend        sends that call again, unchanged, and answers with the deployer's status and body
func (s *Service) Demo() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /demo/last-request", func(w http.ResponseWriter, _ *http.Request) {
		sent, ok := s.hop.LastSent()
		if !ok {
			mesh.Write(w, mesh.Failed(http.StatusNotFound, "no call has been sent yet"))
			return
		}
		mesh.Write(w, mesh.JSON(http.StatusOK, sent))
	})
	mux.HandleFunc("POST /demo/resend", func(w http.ResponseWriter, r *http.Request) {
		answer, err := s.hop.Resend(r.Context())
		if err != nil {
			mesh.Write(w, mesh.Failed(http.StatusConflict, "no call could be sent again"))
			return
		}
		mesh.Write(w, answer)
	})
	return mux
}

// readDeploy reads a deployment from a request's body: every member present, and a commit and a digest that
// are well formed.
func readDeploy(w http.ResponseWriter, r *http.Request) (Deploy, bool) {
	var d Deploy
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, mesh.MaxBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return d, false
	}
	if err := mesh.ReadJSON(body, &d); err != nil {
		mesh.Write(w, mesh.Failed(http.StatusBadRequest, err.Error()))
		return d, false
	}
	if d.Requirement == "" || d.Environment == "" || !mesh.IsCommit(d.Commit) || !mesh.IsDigest(d.Digest) {
		mesh.Write(w, mesh.Failed(http.StatusBadRequest,
			"a deployment names a requirement, a commit, an image digest and an environment"))
		return d, false
	}
	return d, true
}

// open records a check for the deployment the pipeline describes, pending a person's approval.
func (s *Service) open(w http.ResponseWriter, r *http.Request) {
	asked, ok := readDeploy(w, r)
	if !ok {
		return
	}
	var b [16]byte
	// Read never returns an error: it crashes the program if the system's source fails.
	rand.Read(b[:])
	id := hex.EncodeToString(b[:])
	s.mu.Lock()
	s.checks[id] = &check{asked: asked, state: pending}
	s.mu.Unlock()
	mesh.Write(w, mesh.JSON(http.StatusCreated, map[string]string{"id": id}))
}

// approve records a person's approval of a pending check: what the check asks for is what they approved.
func (s *Service) approve(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.checks[r.PathValue("id")]
	switch {
	case !ok:
		mesh.Write(w, mesh.Failed(http.StatusNotFound, "no such check"))
	case c.state != pending:
		mesh.Write(w, mesh.Failed(http.StatusConflict, "the check is not pending"))
	default:
		c.state, c.approved = approved, c.asked
		mesh.Write(w, mesh.JSON(http.StatusOK, c.approved))
	}
}

// deploy starts the request tree of an approved check's deployment, once. The body of its call is what the
// pipeline asks for in this request; the facts are what the person approved. A check that is not approved, or
// whose deployment is under way, done or of unknown outcome, starts nothing.
//
// The check opens again only when the deployer answered that it did not deploy. Where no answer came, or an
// answer that could not be verified, the deployer may have deployed, so the check stays closed as unknown: a
// second request for it must not become a second deployment.
func (s *Service) deploy(w http.ResponseWriter, r *http.Request) {
	asked, ok := readDeploy(w, r)
	if !ok {
		return
	}
	id := r.PathValue("id")
	s.mu.Lock()
	c, ok := s.checks[id]
	if !ok || c.state != approved {
		s.mu.Unlock()
		switch {
		case !ok:
			mesh.Write(w, mesh.Failed(http.StatusNotFound, "no such check"))
		case c.state == unknown:
			mesh.Write(w, mesh.Failed(http.StatusConflict,
				"the outcome of the check's deployment is unknown, and a person must look before another is made"))
		default:
			mesh.Write(w, mesh.Failed(http.StatusConflict, "the check is not approved, or its deployment was made"))
		}
		return
	}
	c.state = deploying
	stated := c.approved
	s.mu.Unlock()

	answer, outcome := s.start(r, asked, stated)
	s.mu.Lock()
	switch outcome {
	case made:
		c.state = deployed
	case refused:
		c.state = approved
	default:
		c.state = unknown
	}
	s.mu.Unlock()
	mesh.Write(w, answer)
}

// start calls the deployer's production operation with asked as the body and stated as the facts, and returns
// the answer for the pipeline with the outcome: 200 with the deployment when the deployer made it, and
// otherwise 502, with the deployer's reason code or its own words where it gave either.
//
// The deployer refuses a request before it deploys and answers each refusal with a 4xx status, so such an answer
// says nothing was deployed. Anything else that is not a verified 201 is unclear: a call that failed, which the
// deployer may have served before the failure, a 201 whose attestation did not verify, or a 5xx, which the
// deployer can give after it has deployed.
func (s *Service) start(r *http.Request, asked, stated Deploy) (mesh.Answer, int) {
	facts, err := intent.NewFacts(
		intent.Str("requirement", stated.Requirement),
		intent.Str("commit", stated.Commit),
		intent.Str("digest", stated.Digest),
		intent.Str("environment", stated.Environment),
	)
	if err != nil {
		// Nothing was sent.
		return mesh.Failed(http.StatusBadGateway, "what was approved cannot be stated as facts"), refused
	}
	reply, err := s.hop.CallStating(r.Context(), facts, "deployer", http.MethodPost, "/deployments/production",
		mesh.JSON(0, asked).Body)
	switch {
	case err != nil:
		return mesh.Failed(http.StatusBadGateway,
			"the deployer gave no answer, so the outcome of the deployment is unknown"), unclear
	case reply.Status == http.StatusCreated && reply.Attested:
		return mesh.Answer{Status: http.StatusOK, Body: reply.Body}, made
	case reply.Status < 400 || reply.Status > 499:
		return mesh.Failed(http.StatusBadGateway,
			"the deployer's answer does not say whether it deployed, so the outcome is unknown"), unclear
	}
	var refusal struct {
		Reason string `json:"reason"`
		Error  string `json:"error"`
	}
	_ = json.Unmarshal(reply.Body, &refusal)
	return mesh.JSON(http.StatusBadGateway, struct {
		Error  string `json:"error"`
		Reason string `json:"reason,omitempty"`
		Detail string `json:"detail,omitempty"`
	}{"the deployment was not made", refusal.Reason, refusal.Error}), refused
}
