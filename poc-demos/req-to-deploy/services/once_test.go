// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package services_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/approval"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/deployer"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/meshtest"
)

// TestARefusedDeploymentLeavesTheCheckOpen: the deployer answers that it did not deploy, INTENT_DENIED, so the
// check is still approved: the request for what was approved then deploys, once, and the check is closed.
func TestARefusedDeploymentLeavesTheCheckOpen(t *testing.T) {
	d, _ := startDemo(t)
	d.built(commitA)
	id := d.approved(production(commitA))
	wrong := production(commitA)
	wrong.Requirement = "REQ-8"
	if status, body := d.deploy(id, wrong); status != http.StatusBadGateway || member(body, "reason") != "INTENT_DENIED" {
		t.Fatalf("approval answered %d %s, want 502 with the reason INTENT_DENIED", status, body)
	}
	d.wantDeployments(staged(commitA))
	if status, body := d.deploy(id, production(commitA)); status != http.StatusOK {
		t.Fatalf("the approved request answered %d %s, want 200", status, body)
	}
	if status, body := d.deploy(id, production(commitA)); status != http.StatusConflict {
		t.Fatalf("a request after the deployment answered %d %s, want 409", status, body)
	}
	d.wantDeployments(staged(commitA), released(commitA))
}

// TestADeploymentOfUnknownOutcomeClosesTheCheck: approval sends an approved deployment and does not learn what
// became of it: the connection drops before the deployer reads the request, or after it has deployed; the answer
// arrives without its attestation; or it arrives as a 500. In each case the check is closed as unknown, and the
// pipeline's next request for it is refused and sends the deployer nothing, so there is the one production
// deployment where the deployer made one, and none where it did not.
func TestADeploymentOfUnknownOutcomeClosesTheCheck(t *testing.T) {
	for _, tc := range []struct {
		fault    string
		deployed bool
	}{{lostBefore, false}, {lostAfter, true}, {unattested, true}, {brokenTo, true}} {
		t.Run(tc.fault, func(t *testing.T) {
			d, _ := startDemo(t)
			d.built(commitA)
			want := []deployer.Deployment{staged(commitA)}
			if tc.deployed {
				want = append(want, released(commitA))
			}
			id := d.approved(production(commitA))

			d.atDeployer.failNext(tc.fault)
			status, body := d.deploy(id, production(commitA))
			if status != http.StatusBadGateway || !strings.Contains(member(body, "error"), "unknown") {
				t.Fatalf("approval answered %d %s, want 502 saying the outcome is unknown", status, body)
			}
			d.wantDeployments(want...)
			sent := len(d.atDeployer.exchanges())

			for range 2 {
				status, body = d.deploy(id, production(commitA))
				if status != http.StatusConflict || !strings.Contains(member(body, "error"), "unknown") {
					t.Fatalf("the next request answered %d %s, want 409 saying the outcome is unknown", status, body)
				}
			}
			if again := len(d.atDeployer.exchanges()); again != sent {
				t.Fatalf("the deployer was sent %d more requests, want none", again-sent)
			}
			d.wantDeployments(want...)
		})
	}
}

// TestACallerSendsNothingToAnotherMembersCertificate: approval is configured with an address for the deployer
// at which ci's certificate answers, as it would if ci, or whoever holds its identity, stood in the way. The
// certificate is the mesh's, but not the deployer's, so approval's connection fails before any request is sent:
// the listener there reads no stamped request and no body. approval does not know the outcome, so the check is
// closed.
func TestACallerSendsNothingToAnotherMembersCertificate(t *testing.T) {
	d, m := startDemo(t)
	d.built(commitA)

	ciIdentity, err := mesh.LoadIdentity(m.TLSDir(), "ci")
	if err != nil {
		t.Fatal(err)
	}
	var reached atomic.Int64
	impostor := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusCreated)
	}))
	impostor.TLS = ciIdentity.Server()
	impostor.StartTLS()
	t.Cleanup(impostor.Close)

	hop, err := mesh.Load(approval.Role, mesh.Config{
		KeysDir: m.KeysDir, PolicyDir: m.PolicyDir, Origins: m.Origins, Now: d.clock.now,
		Addresses: map[string]string{"deployer": impostor.URL},
		Log:       slog.New(slog.DiscardHandler),
	})
	if err != nil {
		t.Fatal(err)
	}
	misled := httptest.NewServer(approval.New(hop).Handler())
	t.Cleanup(misled.Close)
	through := *d
	through.approvalURL = misled.URL

	id := through.approved(production(commitA))
	status, body := through.deploy(id, production(commitA))
	if status != http.StatusBadGateway || !strings.Contains(member(body, "error"), "unknown") {
		t.Fatalf("approval answered %d %s, want 502 saying the outcome is unknown", status, body)
	}
	if n := reached.Load(); n != 0 {
		t.Fatalf("the listener with ci's certificate was sent %d requests, want none", n)
	}
	d.wantDeployments(staged(commitA))

	// The control: the same listener is reached by a caller that expects ci there, so only the name stood in
	// the way.
	own, err := mesh.LoadIdentity(m.TLSDir(), "approval")
	if err != nil {
		t.Fatal(err)
	}
	client := own.Client("ci")
	defer client.CloseIdleConnections()
	if status, _, err := postOver(client, impostor.URL+"/deployments/production", nil, nil); err != nil ||
		status != http.StatusCreated || reached.Load() != 1 {
		t.Fatalf("a caller expecting ci there got %d, %v, reaching it %d times; want 201, once", status, err,
			reached.Load())
	}
}

// TestAServiceNotStartedForTheDemoKeepsNoRequest: the four services run as they do without -demo-listen. After
// a build and an approved deployment, ci has kept no request to hand out and approval none to hand out or send
// again, so nothing more reaches the deployer.
func TestAServiceNotStartedForTheDemoKeepsNoRequest(t *testing.T) {
	m := meshtest.New(t, meshtest.PolicyDir(t))
	held := &clock{}
	held.ms.Store(meshtest.Now)
	d := start(t, m.KeysDir, m.PolicyDir, m.Origins, held.now, false)
	d.built(commitA)
	if status, body := d.deploy(d.approved(production(commitA)), production(commitA)); status != http.StatusOK {
		t.Fatalf("approval answered %d %s, want 200", status, body)
	}
	if n := len(d.ci.Builds()); n != 1 || d.ci.Builds()[0].Digest != ci.DigestOf(commitA) {
		t.Fatalf("ci made %d builds, want the one", n)
	}
	sent := len(d.atDeployer.exchanges())

	for name, url := range map[string]string{"ci": d.ciDemoURL, "approval": d.approvalDemoURL} {
		if status, body := get(t, url+"/demo/last-request"); status != http.StatusNotFound {
			t.Errorf("%s handed out %d %s, want 404", name, status, body)
		}
	}
	if status, body := post(t, d.approvalDemoURL+"/demo/resend", nil, nil); status != http.StatusConflict {
		t.Errorf("approval's resend answered %d %s, want 409", status, body)
	}
	if again := len(d.atDeployer.exchanges()); again != sent {
		t.Fatalf("the deployer was sent %d more requests, want none", again-sent)
	}
	d.wantDeployments(staged(commitA), released(commitA))
}
