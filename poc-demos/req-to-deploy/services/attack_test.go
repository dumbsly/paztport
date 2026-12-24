// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package services_test

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/keys"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/attack"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/deployer"
)

// TestTheDemosAttacksAreEachRefusedByTheirOwnCheck plays the attack program's four attackers against services
// started for the demo, each with what its scene says was stolen, taken from the demo's endpoints as the running
// demo takes it: the agent with its own key and a certificate, then with none; ci's key and certificate on the
// chain of a genuine build; approval's stamped deployment in ci's hands; and approval's own duplicate. Each gets
// the refusal its scene names, and what the demo's endpoints list afterwards is the one build, its staging
// deployment and the one approved deployment.
func TestTheDemosAttacksAreEachRefusedByTheirOwnCheck(t *testing.T) {
	d, m := startDemo(t)
	m.Identity(t, "agent")
	own, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "session.key")
	if err := os.WriteFile(keyFile, []byte(own.Text()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mesh := attack.Mesh{Deployer: d.deployURL, TLSDir: m.TLSDir(), Now: d.clock.now}
	asked := attack.Deploy{Requirement: requirement, Commit: commitA, Digest: ci.DigestOf(commitA),
		Environment: deployer.Production}
	want := func(name string, got attack.Result, err error, line string) {
		t.Helper()
		if err != nil || got.String() != line {
			t.Fatalf("%s: %q, %v; want %q", name, got, err, line)
		}
	}

	if _, err := attack.StolenCI(t.Context(), mesh, m.KeysDir, m.PolicyDir, d.ciDemoURL+"/demo/last-request", asked); err == nil {
		t.Fatal("ci's key extended a chain before ci received any")
	}
	d.built(commitA)

	got, err := attack.Agent(t.Context(), mesh, keyFile, "session", "agent", asked)
	want("the agent", got, err, "403 BAD_ORIGIN")
	if got, err := attack.Agent(t.Context(), mesh, keyFile, "session", "", asked); err == nil {
		t.Fatalf("the agent with no certificate was answered %q, want no answer", got)
	}
	got, err = attack.StolenCI(t.Context(), mesh, m.KeysDir, m.PolicyDir, d.ciDemoURL+"/demo/last-request", asked)
	want("ci's stolen key", got, err, "403 PATH_NOT_ALLOWED")
	d.wantDeployments(staged(commitA))

	if status, body := d.deploy(d.approved(production(commitA)), production(commitA)); status != http.StatusOK {
		t.Fatalf("approval answered %d %s, want 200", status, body)
	}
	got, err = attack.WrongPeer(t.Context(), mesh, d.approvalDemoURL+"/demo/last-request", "ci")
	want("another peer", got, err, "403 PEER_MISMATCH")
	got, err = attack.Replay(t.Context(), d.approvalDemoURL+"/demo/resend")
	want("approval's duplicate", got, err, "403 REPLAY")
	d.wantDeployments(staged(commitA), released(commitA))

	// What the driver reads is what the services hold.
	status, body := get(t, d.deployDemoURL+"/demo/deployments")
	var listed []deployer.Deployment
	if err := json.Unmarshal(body, &listed); status != http.StatusOK || err != nil ||
		!slices.Equal(listed, d.deployer.Deployments()) {
		t.Fatalf("the deployer lists %d %s, want its deployments", status, body)
	}
	status, body = get(t, d.ciDemoURL+"/demo/builds")
	var built []ci.Build
	if err := json.Unmarshal(body, &built); status != http.StatusOK || err != nil || !slices.Equal(built, d.ci.Builds()) {
		t.Fatalf("ci lists %d %s, want its builds", status, body)
	}
}
