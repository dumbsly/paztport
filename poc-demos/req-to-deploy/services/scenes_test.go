// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package services_test

import (
	"net/http"
	"slices"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/intent"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/approval"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/deployer"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/webhook"
)

// chainAt returns the chain and the blocks the exchange's request carried.
func chainAt(t *testing.T, e exchange) (stamp.Chain, stamp.Blocks) {
	t.Helper()
	chain, code := stamp.ReadChain(e.header.Get(wire.Chain))
	if code != reason.OK {
		t.Fatalf("the request's chain does not read: %s", code)
	}
	blocks, err := stamp.ReadBlocks(e.header.Get(wire.Extensions))
	if err != nil {
		t.Fatalf("the request's blocks do not read: %v", err)
	}
	return chain, blocks
}

// routeOf returns each stamp's signer and receiver, in chain order.
func routeOf(chain stamp.Chain) []string {
	var hops []string
	for _, s := range chain {
		hops = append(hops, s.Svc+">"+s.Rcv)
	}
	return hops
}

// TestASignedPushIsBuiltAndDeployedToStaging: a push GitHub signed starts a request tree at webhook, ci builds
// the commit, and the deployer puts the image on staging, on the route webhook, ci#build,
// deployer#deployStaging. Each answer on the way back is attested.
func TestASignedPushIsBuiltAndDeployedToStaging(t *testing.T) {
	d, _ := startDemo(t)
	status, body := d.push(commitA)
	if status != http.StatusAccepted || member(body, "digest") != ci.DigestOf(commitA) {
		t.Fatalf("the webhook answered %d %s", status, body)
	}
	if want := []ci.Build{{Commit: commitA, Digest: ci.DigestOf(commitA)}}; !slices.Equal(d.ci.Builds(), want) {
		t.Fatalf("ci built %+v, want %+v", d.ci.Builds(), want)
	}
	d.wantDeployments(staged(commitA))

	atCI, atDeployer := d.atCI.exchanges(), d.atDeployer.exchanges()
	if len(atCI) != 1 || len(atDeployer) != 1 || !atCI[0].attested || !atDeployer[0].attested {
		t.Fatalf("ci served %d requests and the deployer %d, want one each, attested", len(atCI), len(atDeployer))
	}
	chain, _ := chainAt(t, atDeployer[0])
	if want := []string{"webhook>ci#build", "ci>deployer#deployStaging"}; !slices.Equal(routeOf(chain), want) {
		t.Fatalf("the deployer was reached by %q, want %q", routeOf(chain), want)
	}
}

// TestAnApprovedCheckDeploysWhatWasApprovedToProduction: the pipeline opens a check, a person approves it, and
// the pipeline's request for that deployment reaches the deployer on the route approval, deployer#deployProd,
// with the approved values as the origin's facts. The deployer deploys the approved digest, once: the check
// starts no second deployment.
func TestAnApprovedCheckDeploysWhatWasApprovedToProduction(t *testing.T) {
	d, _ := startDemo(t)
	id := d.approved(production(commitA))
	status, body := d.deploy(id, production(commitA))
	if status != http.StatusOK || member(body, "digest") != ci.DigestOf(commitA) {
		t.Fatalf("approval answered %d %s", status, body)
	}
	d.wantDeployments(released(commitA))

	seen := d.atDeployer.exchanges()
	if len(seen) != 1 || !seen[0].attested {
		t.Fatalf("the deployer served %d requests, want one, attested", len(seen))
	}
	chain, blocks := chainAt(t, seen[0])
	if want := []string{"approval>deployer#deployProd"}; !slices.Equal(routeOf(chain), want) {
		t.Fatalf("the deployer was reached by %q, want %q", routeOf(chain), want)
	}
	items, _ := blocks[0].Items(intent.Name)
	want := `{"facts":{"commit":"` + commitA + `","digest":"` + ci.DigestOf(commitA) +
		`","environment":"production","requirement":"` + requirement + `"}}`
	if !slices.Equal(items, []string{want}) {
		t.Fatalf("the origin stated %q, want the one item %s", items, want)
	}

	if status, body := d.deploy(id, production(commitA)); status != http.StatusConflict {
		t.Fatalf("a second request for the same check answered %d %s, want 409", status, body)
	}
	d.wantDeployments(released(commitA))
	if n := len(d.atDeployer.exchanges()); n != 1 {
		t.Fatalf("the deployer was sent %d requests, want the one", n)
	}
}

// TestAPushGitHubDidNotSignStartsNothing: a delivery with no signature, a signature under another secret, the
// signature of another body, a signature that is not hex, or one under another scheme is refused 401, and ci is
// sent nothing. The same body with GitHub's signature is built.
func TestAPushGitHubDidNotSignStartsNothing(t *testing.T) {
	d, _ := startDemo(t)
	body := pushOf(commitA)
	genuine := githubSignature(webhookSecret, body)
	for name, headers := range map[string]map[string]string{
		"no signature":             nil,
		"an empty signature":       {webhook.SignatureHeader: ""},
		"another secret":           {webhook.SignatureHeader: githubSignature("a-guess", body)},
		"another body's signature": {webhook.SignatureHeader: githubSignature(webhookSecret, pushOf(commitB))},
		"not hex":                  {webhook.SignatureHeader: "sha256=" + genuine[len("sha256="):len(genuine)-2] + "zz"},
		"cut short":                {webhook.SignatureHeader: genuine[:len(genuine)-2]},
		"another scheme":           {webhook.SignatureHeader: "sha1=" + genuine[len("sha256="):]},
	} {
		if status, answer := post(t, d.webhookURL+"/github", body, headers); status != http.StatusUnauthorized {
			t.Errorf("%s: the webhook answered %d %s, want 401", name, status, answer)
		}
	}
	if sent, builds := len(d.atCI.exchanges()), len(d.ci.Builds()); sent != 0 || builds != 0 {
		t.Fatalf("ci was sent %d requests and built %d commits, want none", sent, builds)
	}
	d.wantDeployments()

	if status, answer := post(t, d.webhookURL+"/github", body,
		map[string]string{webhook.SignatureHeader: genuine}); status != http.StatusAccepted {
		t.Fatalf("the signed delivery answered %d %s, want 202", status, answer)
	}
	d.wantDeployments(staged(commitA))
}

// TestACheckNobodyApprovedStartsNothing: the pipeline asks for the deployment of a check that is still pending,
// and of a check that does not exist. approval refuses both and the deployer is sent nothing. Once a person
// approves the pending check, the same request deploys.
func TestACheckNobodyApprovedStartsNothing(t *testing.T) {
	d, _ := startDemo(t)
	asked := production(commitA)
	status, body := post(t, d.approvalURL+"/checks", toJSON(t, asked), nil)
	id := member(body, "id")
	if status != http.StatusCreated || id == "" {
		t.Fatalf("opening a check: %d %s", status, body)
	}
	if status, body := d.deploy(id, asked); status != http.StatusConflict {
		t.Fatalf("the pending check's deployment answered %d %s, want 409", status, body)
	}
	if status, body := d.deploy("0123456789abcdef0123456789abcdef", asked); status != http.StatusNotFound {
		t.Fatalf("an unknown check's deployment answered %d %s, want 404", status, body)
	}
	if n := len(d.atDeployer.exchanges()); n != 0 {
		t.Fatalf("the deployer was sent %d requests, want none", n)
	}
	d.wantDeployments()

	if status, body := post(t, d.approvalURL+"/checks/"+id+"/approve", nil, nil); status != http.StatusOK {
		t.Fatalf("approving the check: %d %s", status, body)
	}
	if status, body := d.deploy(id, asked); status != http.StatusOK {
		t.Fatalf("the approved check's deployment answered %d %s, want 200", status, body)
	}
	d.wantDeployments(released(commitA))
}

// approvedFacts returns the facts approval states for asked.
func approvedFacts(t *testing.T, asked approval.Deploy) intent.Facts {
	t.Helper()
	facts, err := intent.NewFacts(
		intent.Str(deployer.FactRequirement, asked.Requirement), intent.Str(deployer.FactCommit, asked.Commit),
		intent.Str(deployer.FactDigest, asked.Digest), intent.Str(deployer.FactEnvironment, asked.Environment))
	if err != nil {
		t.Fatal(err)
	}
	return facts
}

// actingOnIntent returns settings that act on intent.
func actingOnIntent(t *testing.T) verify.Extensions {
	t.Helper()
	ext, err := verify.NewExtensions([]string{intent.Name})
	if err != nil {
		t.Fatal(err)
	}
	return ext
}

// TestTheAgentCallingTheDeployerItselfIsRefused is scene 3. The agent can reach the deployer's address, so it
// stamps a production deployment itself, with keys of its own, stating the facts it would like to be true. As
// its own origin, session, it is BAD_ORIGIN: no route starts there. Calling itself approval does not help: the
// keyring holds approval's key, not the agent's, so the stamp is BAD_SIGNATURE. The very same call stamped with
// approval's key is deployed, so only the signer differs.
func TestTheAgentCallingTheDeployerItselfIsRefused(t *testing.T) {
	d, m := startDemo(t)
	own, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	asked := production(commitA)
	body := toJSON(t, asked)
	const target = "/deployments/production"
	call := func(svc string, key keys.Private) (int, []byte) {
		out, err := d.callerOf(svc, key, true, actingOnIntent(t)).
			StampWithFacts(http.MethodPost, target, "deployer", body, nil, approvedFacts(t, asked))
		if err != nil {
			t.Fatal(err)
		}
		return d.send(out, target, body)
	}

	status, answer := call("session", own)
	wantRefusal(t, status, answer, "BAD_ORIGIN")
	status, answer = call("approval", own)
	wantRefusal(t, status, answer, "BAD_SIGNATURE")
	d.wantDeployments()

	if status, answer := call("approval", m.Keys["approval"]); status != http.StatusCreated {
		t.Fatalf("the same call under approval's key answered %d %s, want 201", status, answer)
	}
	d.wantDeployments(released(commitA))
}

// TestAStolenCIKeyDoesNotDeployToProduction is scene 4. Whoever holds ci's key takes a genuine request as ci
// received it, the chain webhook signed for ci#build, and extends it with ci's key to the deployer's production
// operation. Every signature verifies, but no route runs webhook, ci#build, deployer#deployProd, so the
// deployer refuses PATH_NOT_ALLOWED. Starting a request tree as ci is BAD_ORIGIN, for either operation: ci is
// no origin. The control is the genuine request itself, whose chain ci extended to staging with the same key.
func TestAStolenCIKeyDoesNotDeployToProduction(t *testing.T) {
	d, m := startDemo(t)
	if status, body := d.push(commitA); status != http.StatusAccepted {
		t.Fatalf("the webhook answered %d %s", status, body)
	}
	d.wantDeployments(staged(commitA))

	received := d.atCI.exchanges()[0]
	chain, blocks := chainAt(t, received)
	asked := production(commitA)
	body := toJSON(t, asked)
	out, err := d.callerOf("ci", m.Keys["ci"], false, verify.Extensions{}).Stamp(http.MethodPost,
		"/deployments/production", "deployer", body, paztporthttp.Inbound{Chain: chain, Blocks: blocks}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"webhook>ci#build", "ci>deployer#deployProd"}; !slices.Equal(routeOf(out.Sent), want) {
		t.Fatalf("the forged chain is %q, want %q", routeOf(out.Sent), want)
	}
	status, answer := d.send(out, "/deployments/production", body)
	wantRefusal(t, status, answer, "PATH_NOT_ALLOWED")

	for target, body := range map[string][]byte{
		"/deployments/production": body,
		"/deployments/staging":    toJSON(t, map[string]string{"commit": commitB, "digest": ci.DigestOf(commitB)}),
	} {
		out, err := d.callerOf("ci", m.Keys["ci"], true, verify.Extensions{}).
			Stamp(http.MethodPost, target, "deployer", body, paztporthttp.Inbound{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		status, answer := d.send(out, target, body)
		wantRefusal(t, status, answer, "BAD_ORIGIN")
	}
	d.wantDeployments(staged(commitA))
}

// TestADifferentImageAfterApprovalIsNotDeployed is scene 5. A person approves the image built from one commit.
// The pipeline then asks for another image under the same check. approval states what was approved, the
// deployer compares, and answers INTENT_DENIED, an answer of its own that it attests. Nothing is deployed. Asked
// for the approved image, the same check deploys it.
func TestADifferentImageAfterApprovalIsNotDeployed(t *testing.T) {
	d, _ := startDemo(t)
	id := d.approved(production(commitA))

	swapped := production(commitA)
	swapped.Digest = ci.DigestOf(commitB)
	status, body := d.deploy(id, swapped)
	if status != http.StatusBadGateway || member(body, "reason") != "INTENT_DENIED" {
		t.Fatalf("approval answered %d %s, want 502 with the reason INTENT_DENIED", status, body)
	}
	seen := d.atDeployer.exchanges()
	if len(seen) != 1 {
		t.Fatalf("the deployer was sent %d requests, want one", len(seen))
	}
	wantRefusal(t, seen[0].status, seen[0].answer, "INTENT_DENIED")
	if !seen[0].attested {
		t.Fatal("the deployer did not attest its INTENT_DENIED")
	}
	d.wantDeployments()

	if status, body := d.deploy(id, production(commitA)); status != http.StatusOK {
		t.Fatalf("the approved image's deployment answered %d %s, want 200", status, body)
	}
	d.wantDeployments(released(commitA))
}

// TestEachFactAloneDecidesTheDeployment: the pipeline's request differs from what was approved in one value
// only, each of the four in turn, and each is INTENT_DENIED with nothing deployed. An approval for another
// environment does not deploy to production either, though the request then matches the facts.
func TestEachFactAloneDecidesTheDeployment(t *testing.T) {
	change := func(f func(*approval.Deploy)) approval.Deploy {
		asked := production(commitA)
		f(&asked)
		return asked
	}
	for name, tc := range map[string]struct{ approved, asked approval.Deploy }{
		"requirement": {production(commitA), change(func(a *approval.Deploy) { a.Requirement = "REQ-8" })},
		"commit":      {production(commitA), change(func(a *approval.Deploy) { a.Commit = commitB })},
		"digest":      {production(commitA), change(func(a *approval.Deploy) { a.Digest = ci.DigestOf(commitB) })},
		"environment": {production(commitA), change(func(a *approval.Deploy) { a.Environment = deployer.Staging })},
		"approved for staging, asked for production": {
			change(func(a *approval.Deploy) { a.Environment = deployer.Staging }), production(commitA)},
		"approved for staging, asked for staging": {
			change(func(a *approval.Deploy) { a.Environment = deployer.Staging }),
			change(func(a *approval.Deploy) { a.Environment = deployer.Staging })},
	} {
		t.Run(name, func(t *testing.T) {
			d, _ := startDemo(t)
			id := d.approved(tc.approved)
			if status, body := d.deploy(id, tc.asked); member(body, "reason") != "INTENT_DENIED" {
				t.Fatalf("approval answered %d %s, want the reason INTENT_DENIED", status, body)
			}
			seen := d.atDeployer.exchanges()
			if len(seen) != 1 {
				t.Fatalf("the deployer was sent %d requests, want one", len(seen))
			}
			wantRefusal(t, seen[0].status, seen[0].answer, "INTENT_DENIED")
			d.wantDeployments()
		})
	}
}

// TestTheApprovedDeploymentSentTwiceIsDeployedOnce is scene 6. The stamped request that deployed is sent to
// the deployer again, byte for byte. Within the call window the deployer remembers its nonce key and answers
// REPLAY, to the window's last millisecond. One millisecond later the stamp is too old and the answer is
// EXPIRED, which is checked first. Either way there is one deployment.
func TestTheApprovedDeploymentSentTwiceIsDeployedOnce(t *testing.T) {
	d, _ := startDemo(t)
	if status, body := d.deploy(d.approved(production(commitA)), production(commitA)); status != http.StatusOK {
		t.Fatalf("approval answered %d %s", status, body)
	}
	d.wantDeployments(released(commitA))
	first := d.atDeployer.exchanges()[0]
	if first.status != http.StatusCreated {
		t.Fatalf("the first delivery answered %d, want 201", first.status)
	}
	again := func() (int, []byte) {
		headers := map[string]string{}
		for _, name := range []string{wire.Chain, wire.Proof, wire.Extensions} {
			headers[name] = first.header.Get(name)
		}
		return post(t, d.deployURL+first.target, first.body, headers)
	}

	status, answer := again()
	wantRefusal(t, status, answer, "REPLAY")
	d.clock.ms.Add(verify.CallMaxAgeMs)
	status, answer = again()
	wantRefusal(t, status, answer, "REPLAY")
	d.clock.ms.Add(1)
	status, answer = again()
	wantRefusal(t, status, answer, "EXPIRED")
	d.wantDeployments(released(commitA))
}
