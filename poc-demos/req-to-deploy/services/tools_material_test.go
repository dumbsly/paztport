// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package services_test

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/meshtest"
)

// TestTheServicesRunOnTheToolsMaterial has the Java keygen and policy tool make the mesh's material from the
// committed policy, TLS identities included, as the demo does before it starts the services as processes, and
// runs the two honest paths and one refusal on it, on the system's clock.
//
// It needs the two tool jars, built by mvn install in poc-sdks/java, and a Java that runs them: the one
// PAZTPORT_JAVA names, or else java on the PATH. It skips without the jars or without any java, and when the
// java found on the PATH does not run the tools, which need Java 25. With PAZTPORT_JAVA set, a tool that does
// not run fails the test.
func TestTheServicesRunOnTheToolsMaterial(t *testing.T) {
	policyDir := meshtest.PolicyDir(t)
	tools := filepath.Join(policyDir, "..", "..", "..", "..", "poc-sdks", "java", "tools")
	keygen := filepath.Join(tools, "keygen", "target", "keygen.jar")
	policyTool := filepath.Join(tools, "policy-tool", "target", "policy-tool.jar")
	for _, jar := range []string{keygen, policyTool} {
		if _, err := os.Stat(jar); err != nil {
			t.Skipf("skipped: %s is not built; run mvn -q install -DskipTests in poc-sdks/java", jar)
		}
	}
	java, named := os.Getenv("PAZTPORT_JAVA"), true
	if java == "" {
		found, err := exec.LookPath("java")
		if err != nil {
			t.Skip("skipped: PAZTPORT_JAVA is not set and no java is on the PATH")
		}
		java, named = found, false
	}
	run := func(args ...string) {
		t.Helper()
		out, err := exec.CommandContext(t.Context(), java, args...).CombinedOutput()
		switch {
		case err == nil:
		case named:
			t.Fatalf("%s %v: %v\n%s", java, args, err, out)
		default:
			t.Skipf("skipped: the java on the PATH did not run the tools, which need Java 25; "+
				"name one with PAZTPORT_JAVA: %v", err)
		}
	}
	dir := t.TempDir()
	keysDir, madeDir := filepath.Join(dir, "keys"), filepath.Join(dir, "policy")
	run("-jar", keygen, keysDir, "webhook", "ci", "approval", "deployer", "--tls-only", "agent", "--org", "demo")
	run("-jar", policyTool, filepath.Join(policyDir, "paths.yaml"), keysDir, madeDir)

	d := start(t, keysDir, madeDir, meshtest.Origins(t, policyDir), nil, false)
	if status, body := d.push(commitA); status != http.StatusAccepted {
		t.Fatalf("the webhook answered %d %s, want 202", status, body)
	}
	d.built(commitB)
	id := d.approved(production(commitB))
	swapped := production(commitB)
	swapped.Digest = ci.DigestOf(commitA)
	if status, body := d.deploy(id, swapped); member(body, "reason") != "INTENT_DENIED" {
		t.Fatalf("approval answered %d %s, want the reason INTENT_DENIED", status, body)
	}
	if status, body := d.deploy(id, production(commitB)); status != http.StatusOK {
		t.Fatalf("approval answered %d %s, want 200", status, body)
	}
	d.wantDeployments(staged(commitA), staged(commitB), released(commitB))

	// The services were not started for the demo, so they kept no request to hand out or send again.
	if status, body := get(t, d.ciDemoURL+"/demo/last-request"); status != http.StatusNotFound {
		t.Errorf("ci handed out %d %s, want 404", status, body)
	}
	if status, body := post(t, d.approvalDemoURL+"/demo/resend", nil, nil); status != http.StatusConflict {
		t.Errorf("approval's resend answered %d %s, want 409", status, body)
	}
	d.wantDeployments(staged(commitA), staged(commitB), released(commitB))
}
