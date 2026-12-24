// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package services_test

import (
	"crypto/tls"
	"net/http"
	"slices"
	"strings"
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
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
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

// TestAnApprovedCheckDeploysWhatWasApprovedToProduction: a commit is built and staged; the pipeline opens a
// check for that image, a person approves it, and the pipeline's request for that deployment reaches the
// deployer on the route approval, deployer#deployProd, with the approved values as the origin's facts. The
// deployer deploys the approved digest, once: the check starts no second deployment.
func TestAnApprovedCheckDeploysWhatWasApprovedToProduction(t *testing.T) {
	d, _ := startDemo(t)
	d.built(commitA)
	id := d.approved(production(commitA))
	status, body := d.deploy(id, production(commitA))
	if status != http.StatusOK || member(body, "digest") != ci.DigestOf(commitA) {
		t.Fatalf("approval answered %d %s", status, body)
	}
	d.wantDeployments(staged(commitA), released(commitA))

	seen := d.atDeployer.exchanges()
	if len(seen) != 2 || !seen[1].attested {
		t.Fatalf("the deployer served %d requests, want the staging and the production one, attested", len(seen))
	}
	chain, blocks := chainAt(t, seen[1])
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
	d.wantDeployments(staged(commitA), released(commitA))
	if n := len(d.atDeployer.exchanges()); n != 2 {
		t.Fatalf("the deployer was sent %d requests, want the two", n)
	}
}

// TestAPushGitHubDidNotSignStartsNothing: a delivery with no signature, a signature under another secret, the
// signature of another body, a signature that is not hex, or one under another scheme is refused 401, and ci is
// sent nothing. Nor is it remembered: the same delivery with GitHub's signature is built.
func TestAPushGitHubDidNotSignStartsNothing(t *testing.T) {
	d, _ := startDemo(t)
	body := pushOf(commitA)
	headers := delivery("push", body)
	genuine := headers[webhook.SignatureHeader]
	for name, signature := range map[string]string{
		"an empty signature":       "",
		"another secret":           githubSignature("a-guess", body),
		"another body's signature": githubSignature(webhookSecret, pushOf(commitB)),
		"not hex":                  "sha256=" + genuine[len("sha256="):len(genuine)-2] + "zz",
		"cut short":                genuine[:len(genuine)-2],
		"another scheme":           "sha1=" + genuine[len("sha256="):],
	} {
		headers[webhook.SignatureHeader] = signature
		if status, answer := post(t, d.webhookURL+"/github", body, headers); status != http.StatusUnauthorized {
			t.Errorf("%s: the webhook answered %d %s, want 401", name, status, answer)
		}
	}
	delete(headers, webhook.SignatureHeader)
	if status, answer := post(t, d.webhookURL+"/github", body, headers); status != http.StatusUnauthorized {
		t.Errorf("no signature: the webhook answered %d %s, want 401", status, answer)
	}
	if sent, builds := len(d.atCI.exchanges()), len(d.ci.Builds()); sent != 0 || builds != 0 {
		t.Fatalf("ci was sent %d requests and built %d commits, want none", sent, builds)
	}
	d.wantDeployments()

	headers[webhook.SignatureHeader] = genuine
	if status, answer := post(t, d.webhookURL+"/github", body, headers); status != http.StatusAccepted {
		t.Fatalf("the signed delivery answered %d %s, want 202", status, answer)
	}
	d.wantDeployments(staged(commitA))
}

// TestOnlyAPushToMainIsBuilt: GitHub signs every delivery, so the signature alone says nothing of what
// happened. A signed push to another branch, a signed pull request event that carries a commit, a signed
// deletion of main, by its flag or by its all-zero commit, and a signed delivery of another kind are each
// acknowledged, 200 with the reason it is ignored, and start nothing. A signed delivery with no id is refused.
// The push to main is then built, once.
func TestOnlyAPushToMainIsBuilt(t *testing.T) {
	d, _ := startDemo(t)
	zeros := strings.Repeat("0", 40)
	for name, tc := range map[string]struct {
		event, body string
	}{
		"a push to another branch":   {"push", `{"ref":"refs/heads/feature","after":"` + commitA + `"}`},
		"a push to a tag named main": {"push", `{"ref":"refs/tags/main","after":"` + commitA + `"}`},
		"a pull request event": {"pull_request",
			`{"action":"opened","ref":"refs/heads/main","after":"` + commitA + `"}`},
		"main deleted, by its flag":   {"push", `{"ref":"refs/heads/main","after":"` + commitA + `","deleted":true}`},
		"main deleted, by its commit": {"push", `{"ref":"refs/heads/main","after":"` + zeros + `"}`},
		"a ping":                      {"ping", `{"zen":"Keep it logically awesome."}`},
		"no event named":              {"", string(pushOf(commitB))},
	} {
		headers := delivery(tc.event, []byte(tc.body))
		if tc.event == "" {
			delete(headers, webhook.EventHeader)
		}
		status, answer := post(t, d.webhookURL+"/github", []byte(tc.body), headers)
		if status != http.StatusOK || member(answer, "ignored") == "" {
			t.Errorf("%s: the webhook answered %d %s, want 200 with why it is ignored", name, status, answer)
		}
	}
	body := []byte(`{"ref":"refs/heads/main","after":"` + commitB + `"}`)
	headers := delivery("push", body)
	delete(headers, webhook.DeliveryHeader)
	if status, answer := post(t, d.webhookURL+"/github", body, headers); status != http.StatusBadRequest {
		t.Errorf("no delivery id: the webhook answered %d %s, want 400", status, answer)
	}
	if sent, builds := len(d.atCI.exchanges()), len(d.ci.Builds()); sent != 0 || builds != 0 {
		t.Fatalf("ci was sent %d requests and built %d commits, want none", sent, builds)
	}
	d.wantDeployments()

	d.built(commitA)
	if sent := len(d.atCI.exchanges()); sent != 1 {
		t.Fatalf("ci was sent %d requests, want the one", sent)
	}
	d.wantDeployments(staged(commitA))
}

// TestADeliverySentAgainIsNotBuiltAgain: a push to main is built. The same delivery sent again, headers and
// all, is acknowledged and builds nothing, and so is its body under a new delivery id, since the signature
// covers the body alone and whoever holds the delivery can choose the id. A new push of the same commit is
// GitHub's own, with a body and a signature of its own, and is built.
func TestADeliverySentAgainIsNotBuiltAgain(t *testing.T) {
	d, _ := startDemo(t)
	body := pushOf(commitA)
	headers := delivery("push", body)
	if status, answer := post(t, d.webhookURL+"/github", body, headers); status != http.StatusAccepted {
		t.Fatalf("the delivery answered %d %s, want 202", status, answer)
	}
	again := func(name string, headers map[string]string) {
		t.Helper()
		status, answer := post(t, d.webhookURL+"/github", body, headers)
		if status != http.StatusOK || member(answer, "ignored") == "" {
			t.Errorf("%s: the webhook answered %d %s, want 200 with why it is ignored", name, status, answer)
		}
	}
	again("the same delivery", headers)
	again("the same body under a new id", delivery("push", body))
	if sent := len(d.atCI.exchanges()); sent != 1 {
		t.Fatalf("ci was sent %d requests, want the one", sent)
	}
	d.wantDeployments(staged(commitA))

	later := []byte(`{"ref":"refs/heads/main","after":"` + commitA + `","head_commit":{"timestamp":"later"}}`)
	if status, answer := post(t, d.webhookURL+"/github", later, delivery("push", later)); status != http.StatusAccepted {
		t.Fatalf("a new push of the same commit answered %d %s, want 202", status, answer)
	}
	d.wantDeployments(staged(commitA), staged(commitA))
}

// TestACheckNobodyApprovedStartsNothing: the pipeline asks for the deployment of a check that is still pending,
// and of a check that does not exist. approval refuses both and the deployer is sent nothing. Once a person
// approves the pending check, the same request deploys.
func TestACheckNobodyApprovedStartsNothing(t *testing.T) {
	d, _ := startDemo(t)
	d.built(commitA)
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
	if n := len(d.atDeployer.exchanges()); n != 1 {
		t.Fatalf("the deployer was sent %d requests, want the build's alone", n)
	}
	d.wantDeployments(staged(commitA))

	if status, body := post(t, d.approvalURL+"/checks/"+id+"/approve", nil, nil); status != http.StatusOK {
		t.Fatalf("approving the check: %d %s", status, body)
	}
	if status, body := d.deploy(id, asked); status != http.StatusOK {
		t.Fatalf("the approved check's deployment answered %d %s, want 200", status, body)
	}
	d.wantDeployments(staged(commitA), released(commitA))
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
// stamps a production deployment itself, with keys of its own, stating the facts it would like to be true. With
// no certificate of the mesh's CA the connection is refused before any request is read. With one, issued to its
// machine as agent, it is heard: as its own origin, session, it is BAD_ORIGIN, since no route starts there.
// Calling itself approval does not help: the keyring holds approval's key, not the agent's, so the stamp is
// BAD_SIGNATURE. The very same call under approval's key and approval's certificate is deployed, so only the
// sender differs.
func TestTheAgentCallingTheDeployerItselfIsRefused(t *testing.T) {
	d, m := startDemo(t)
	d.built(commitA)
	m.Identity(t, "agent")
	own, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	asked := production(commitA)
	body := toJSON(t, asked)
	const target = "/deployments/production"
	stamped := func(svc string, key keys.Private) paztporthttp.Outbound {
		out, err := d.callerOf(svc, key, true, actingOnIntent(t)).
			StampWithFacts(http.MethodPost, target, "deployer", body, nil, approvedFacts(t, asked))
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	ca, err := mesh.LoadCA(m.TLSDir())
	if err != nil {
		t.Fatal(err)
	}
	bare := mesh.ClientFor(&tls.Config{RootCAs: ca, ServerName: "deployer", MinVersion: tls.VersionTLS13})
	defer bare.CloseIdleConnections()
	if status, answer, err := postOver(bare, d.deployURL+target, body, nil); err == nil {
		t.Fatalf("with no client certificate the deployer answered %d %s, want no answer", status, answer)
	}

	status, answer := d.send("agent", stamped("session", own), target, body)
	wantRefusal(t, status, answer, "BAD_ORIGIN")
	status, answer = d.send("agent", stamped("approval", own), target, body)
	wantRefusal(t, status, answer, "BAD_SIGNATURE")
	d.wantDeployments(staged(commitA))
	if !strings.Contains(d.log.String(), "reason=BAD_ORIGIN suspect=agent") {
		t.Errorf("the deployer's log does not name the peer agent for BAD_ORIGIN:\n%s", d.log)
	}

	status, answer = d.send("approval", stamped("approval", m.Keys["approval"]), target, body)
	if status != http.StatusCreated {
		t.Fatalf("the same call under approval's key answered %d %s, want 201", status, answer)
	}
	d.wantDeployments(staged(commitA), released(commitA))
}

// TestAStolenCIKeyDoesNotDeployToProduction is scene 4. Whoever holds ci's key and its certificate takes a
// genuine request as ci received it, the chain webhook signed for ci#build, and extends it with ci's key to the
// deployer's production operation. Every signature verifies, but no route runs webhook, ci#build, deployer#deployProd, so the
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
	status, answer := d.send("ci", out, "/deployments/production", body)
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
		status, answer := d.send("ci", out, target, body)
		wantRefusal(t, status, answer, "BAD_ORIGIN")
	}
	d.wantDeployments(staged(commitA))
}

// TestADifferentImageAfterApprovalIsNotDeployed is scene 5. A person approves the image built from one commit.
// The pipeline then asks for another image under the same check. approval states what was approved, the
// deployer compares, and answers INTENT_DENIED, an answer of its own that it attests, though the other image was
// built and staged too. Nothing is deployed. Asked for the approved image, the same check deploys it.
func TestADifferentImageAfterApprovalIsNotDeployed(t *testing.T) {
	d, _ := startDemo(t)
	d.built(commitA)
	d.built(commitB)
	id := d.approved(production(commitA))

	swapped := production(commitA)
	swapped.Digest = ci.DigestOf(commitB)
	status, body := d.deploy(id, swapped)
	if status != http.StatusBadGateway || member(body, "reason") != "INTENT_DENIED" {
		t.Fatalf("approval answered %d %s, want 502 with the reason INTENT_DENIED", status, body)
	}
	refused := d.atDeployer.last(t)
	wantRefusal(t, refused.status, refused.answer, "INTENT_DENIED")
	if !refused.attested {
		t.Fatal("the deployer did not attest its INTENT_DENIED")
	}
	d.wantDeployments(staged(commitA), staged(commitB))
	if !strings.Contains(d.log.String(), "operation=deployProd reason=INTENT_DENIED peer=approval") {
		t.Errorf("the deployer's log does not hold the refusal:\n%s", d.log)
	}
	for _, value := range []string{commitA, commitB, ci.DigestOf(commitA), ci.DigestOf(commitB), requirement} {
		if strings.Contains(d.log.String(), value) {
			t.Errorf("the log holds the value %s", value)
		}
	}

	if status, body := d.deploy(id, production(commitA)); status != http.StatusOK {
		t.Fatalf("the approved image's deployment answered %d %s, want 200", status, body)
	}
	d.wantDeployments(staged(commitA), staged(commitB), released(commitA))
}

// TestEachFactAloneDecidesTheDeployment: the pipeline's request differs from what was approved in one value
// only, each of the four in turn, and each is INTENT_DENIED with nothing deployed, though both commits were built
// and staged. An approval for another environment does not deploy to production either, though the request then
// matches the facts.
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
			d.built(commitA)
			d.built(commitB)
			id := d.approved(tc.approved)
			if status, body := d.deploy(id, tc.asked); member(body, "reason") != "INTENT_DENIED" {
				t.Fatalf("approval answered %d %s, want the reason INTENT_DENIED", status, body)
			}
			refused := d.atDeployer.last(t)
			wantRefusal(t, refused.status, refused.answer, "INTENT_DENIED")
			d.wantDeployments(staged(commitA), staged(commitB))
		})
	}
}

// TestTheApprovedDeploymentSentTwiceIsDeployedOnce is scene 6. The stamped request that deployed is sent to
// the deployer again by approval, byte for byte. Within the call window the deployer remembers its nonce key and
// answers REPLAY, to the window's last millisecond. One millisecond later the stamp is too old and the answer is
// EXPIRED, which is checked first. Either way there is one production deployment.
func TestTheApprovedDeploymentSentTwiceIsDeployedOnce(t *testing.T) {
	d, _ := startDemo(t)
	d.built(commitA)
	if status, body := d.deploy(d.approved(production(commitA)), production(commitA)); status != http.StatusOK {
		t.Fatalf("approval answered %d %s", status, body)
	}
	d.wantDeployments(staged(commitA), released(commitA))
	first := d.atDeployer.last(t)
	if first.status != http.StatusCreated {
		t.Fatalf("the first delivery answered %d, want 201", first.status)
	}
	again := func() (int, []byte) {
		t.Helper()
		headers := map[string]string{}
		for _, name := range []string{wire.Chain, wire.Proof, wire.Extensions} {
			headers[name] = first.header.Get(name)
		}
		status, answer, err := postOver(d.as("approval"), d.deployURL+first.target, first.body, headers)
		if err != nil {
			t.Fatal(err)
		}
		return status, answer
	}

	status, answer := again()
	wantRefusal(t, status, answer, "REPLAY")
	d.clock.ms.Add(verify.CallMaxAgeMs)
	status, answer = again()
	wantRefusal(t, status, answer, "REPLAY")
	d.clock.ms.Add(1)
	status, answer = again()
	wantRefusal(t, status, answer, "EXPIRED")
	d.wantDeployments(staged(commitA), released(commitA))
}

// TestAStampedDeploymentInAnotherPeersHandsIsNotDeployed: approval stamps an approved deployment, and another
// member of the mesh, ci, gets hold of the request and sends it first. Every stamp verifies, but the peer is not
// the last signer, so the deployer refuses PEER_MISMATCH and names ci. The refusal comes before the nonce is
// touched: when approval then sends the request itself it is deployed, and only approval's own second sending is
// REPLAY.
func TestAStampedDeploymentInAnotherPeersHandsIsNotDeployed(t *testing.T) {
	d, m := startDemo(t)
	d.built(commitA)
	asked := production(commitA)
	body := toJSON(t, asked)
	const target = "/deployments/production"
	out, err := d.callerOf("approval", m.Keys["approval"], true, actingOnIntent(t)).
		StampWithFacts(http.MethodPost, target, "deployer", body, nil, approvedFacts(t, asked))
	if err != nil {
		t.Fatal(err)
	}

	status, answer := d.send("ci", out, target, body)
	wantRefusal(t, status, answer, "PEER_MISMATCH")
	d.wantDeployments(staged(commitA))
	if !strings.Contains(d.log.String(), "reason=PEER_MISMATCH suspect=ci") {
		t.Errorf("the deployer's log does not name the peer ci for PEER_MISMATCH:\n%s", d.log)
	}

	if status, answer := d.send("approval", out, target, body); status != http.StatusCreated {
		t.Fatalf("approval's own sending answered %d %s, want 201", status, answer)
	}
	d.wantDeployments(staged(commitA), released(commitA))
	status, answer = d.send("approval", out, target, body)
	wantRefusal(t, status, answer, "REPLAY")
	d.wantDeployments(staged(commitA), released(commitA))
}

// TestOnlyAnImageTheBuildStagedIsDeployedToProduction: a person approves an image for a commit, and the request
// matches the approval, but the deployer never put that image on staging for that commit, so no build produced
// it: the deployer answers 409, an answer of its own that it attests, and deploys nothing. That holds for an
// image never staged and for one staged for another commit. Once the commit is built, the same check deploys.
func TestOnlyAnImageTheBuildStagedIsDeployedToProduction(t *testing.T) {
	d, _ := startDemo(t)
	wantNotStaged := func(id string, asked approval.Deploy) {
		t.Helper()
		status, body := d.deploy(id, asked)
		if status != http.StatusBadGateway || member(body, "reason") != "" || member(body, "detail") == "" {
			t.Fatalf("approval answered %d %s, want 502 with the deployer's words and no reason code", status, body)
		}
		refused := d.atDeployer.last(t)
		if refused.status != http.StatusConflict || !refused.attested || member(refused.answer, "error") == "" {
			t.Fatalf("the deployer answered %d %s, attested %t; want an attested 409 with an error", refused.status,
				refused.answer, refused.attested)
		}
	}

	never := d.approved(production(commitA))
	wantNotStaged(never, production(commitA))
	d.wantDeployments()

	d.built(commitB)
	other := production(commitA)
	other.Digest = ci.DigestOf(commitB)
	wantNotStaged(d.approved(other), other)
	d.wantDeployments(staged(commitB))
	if !strings.Contains(d.log.String(), "operation=deployProd reason=NOT_ON_STAGING peer=approval") {
		t.Errorf("the deployer's log does not hold the refusal:\n%s", d.log)
	}

	d.built(commitA)
	if status, body := d.deploy(never, production(commitA)); status != http.StatusOK {
		t.Fatalf("after the build, the same check's deployment answered %d %s, want 200", status, body)
	}
	d.wantDeployments(staged(commitB), staged(commitA), released(commitA))
}
