// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package services_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/approval"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/deployer"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/meshtest"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/webhook"
)

// What the tests' mesh is configured with, and the two commits and requirement they deploy.
const (
	webhookSecret    = "the-secret-webhook-shares-with-github"
	deployCredential = "the-credential-only-the-deployer-reads"
	commitA          = "1111111111111111111111111111111111111111"
	commitB          = "2222222222222222222222222222222222222222"
	requirement      = "REQ-7"
)

// clock is the one clock every service of a test reads, held still unless the test moves it.
type clock struct{ ms atomic.Int64 }

func (c *clock) now() int64 { return c.ms.Load() }

// exchange is one request a service received, and the answer it gave.
type exchange struct {
	method, target string
	header         http.Header
	body           []byte
	status         int
	answer         []byte
	attested       bool // the answer carried X-Path-Response
}

// recorder records every exchange of the handler it stands in front of.
type recorder struct {
	next http.Handler

	mu   sync.Mutex
	seen []exchange
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	answer := httptest.NewRecorder()
	rec.next.ServeHTTP(answer, r)
	rec.mu.Lock()
	rec.seen = append(rec.seen, exchange{method: r.Method, target: r.RequestURI, header: r.Header.Clone(),
		body: body, status: answer.Code, answer: answer.Body.Bytes(),
		attested: answer.Header().Get(wire.Response) != ""})
	rec.mu.Unlock()
	for name, values := range answer.Header() {
		w.Header()[name] = values
	}
	w.WriteHeader(answer.Code)
	_, _ = w.Write(answer.Body.Bytes())
}

// exchanges returns what the recorder has seen so far.
func (rec *recorder) exchanges() []exchange {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	return slices.Clone(rec.seen)
}

// demo is the four services, running in process on material of the committed mesh policy.
type demo struct {
	t                                         *testing.T
	clock                                     *clock
	keysDir, policyDir                        string
	webhookURL, ciURL, approvalURL, deployURL string
	ci                                        *ci.Service
	deployer                                  *deployer.Service
	atCI, atDeployer                          *recorder
}

// startDemo makes material from the committed policy and starts the four services on it, their clocks held at
// the time the material is made.
func startDemo(t *testing.T) (*demo, *meshtest.Material) {
	t.Helper()
	m := meshtest.New(t, meshtest.PolicyDir(t))
	held := &clock{}
	held.ms.Store(meshtest.Now)
	d := start(t, m.KeysDir, m.PolicyDir, m.Origins, held.now)
	d.clock = held
	return d, m
}

// start starts the four services on the material in keysDir and policyDir, each loading its own as a process
// would, in the order their addresses need: the deployer, then its callers.
func start(t *testing.T, keysDir, policyDir string, origins []string, now func() int64) *demo {
	t.Helper()
	d := &demo{t: t, keysDir: keysDir, policyDir: policyDir}
	load := func(role mesh.Role) *mesh.Hop {
		hop, err := mesh.Load(role, mesh.Config{
			KeysDir: keysDir, PolicyDir: policyDir, Origins: origins, Now: now,
			Addresses: map[string]string{"ci": d.ciURL, "deployer": d.deployURL},
			Log:       slog.New(slog.DiscardHandler),
		})
		if err != nil {
			t.Fatalf("%s: %v", role.Service, err)
		}
		return hop
	}
	serve := func(h http.Handler) string {
		srv := httptest.NewServer(h)
		t.Cleanup(srv.Close)
		return srv.URL
	}
	must := func(h http.Handler, err error) http.Handler {
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	var err error
	if d.deployer, err = deployer.New(load(deployer.Role), []byte(deployCredential)); err != nil {
		t.Fatal(err)
	}
	d.atDeployer = &recorder{next: must(d.deployer.Handler())}
	d.deployURL = serve(d.atDeployer)

	d.ci = ci.New(load(ci.Role))
	d.atCI = &recorder{next: must(d.ci.Handler())}
	d.ciURL = serve(d.atCI)

	d.webhookURL = serve(must(webhook.New(load(webhook.Role), []byte(webhookSecret))))
	d.approvalURL = serve(approval.New(load(approval.Role)).Handler())
	return d
}

// post sends body to url with headers and returns the status and the body of the answer.
func post(t *testing.T, url string, body []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, answer
}

// toJSON returns v as JSON.
func toJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// member returns the string member name of the JSON object body, "" when it has none.
func member(body []byte, name string) string {
	var object map[string]any
	_ = json.Unmarshal(body, &object)
	s, _ := object[name].(string)
	return s
}

// githubSignature returns GitHub's signature header for body under secret.
func githubSignature(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// pushOf returns the body of a push event for commit, with members the webhook does not read.
func pushOf(commit string) []byte {
	return []byte(`{"ref":"refs/heads/main","after":"` + commit + `","repository":{"full_name":"demo/shop"}}`)
}

// push delivers a push of commit to the webhook, signed as GitHub signs it.
func (d *demo) push(commit string) (int, []byte) {
	d.t.Helper()
	body := pushOf(commit)
	return post(d.t, d.webhookURL+"/github", body,
		map[string]string{webhook.SignatureHeader: githubSignature(webhookSecret, body)})
}

// production returns the deployment of commit's image to production for the tests' requirement.
func production(commit string) approval.Deploy {
	return approval.Deploy{Requirement: requirement, Commit: commit, Digest: ci.DigestOf(commit),
		Environment: deployer.Production}
}

// approved opens a check for asked, as the pipeline does, and approves it, as a person does. It returns the
// check's id.
func (d *demo) approved(asked approval.Deploy) string {
	d.t.Helper()
	status, body := post(d.t, d.approvalURL+"/checks", toJSON(d.t, asked), nil)
	id := member(body, "id")
	if status != http.StatusCreated || id == "" {
		d.t.Fatalf("opening a check: %d %s", status, body)
	}
	if status, body := post(d.t, d.approvalURL+"/checks/"+id+"/approve", nil, nil); status != http.StatusOK {
		d.t.Fatalf("approving the check: %d %s", status, body)
	}
	return id
}

// deploy asks approval to carry out the check id's deployment, describing it as asked.
func (d *demo) deploy(id string, asked approval.Deploy) (int, []byte) {
	d.t.Helper()
	return post(d.t, d.approvalURL+"/checks/"+id+"/deploy", toJSON(d.t, asked), nil)
}

// wantDeployments fails the test unless the deployer has made exactly want, in order, each with the receipt
// only the credential's holder can make.
func (d *demo) wantDeployments(want ...deployer.Deployment) {
	d.t.Helper()
	got := d.deployer.Deployments()
	for i := range want {
		want[i].Receipt = deployer.ReceiptOf([]byte(deployCredential), want[i])
	}
	if !slices.Equal(got, want) {
		d.t.Fatalf("the deployer made %+v, want %+v", got, want)
	}
}

// staged returns the staging deployment of commit's image.
func staged(commit string) deployer.Deployment {
	return deployer.Deployment{Environment: deployer.Staging, Commit: commit, Digest: ci.DigestOf(commit)}
}

// released returns the production deployment of commit's image for the tests' requirement.
func released(commit string) deployer.Deployment {
	return deployer.Deployment{Environment: deployer.Production, Requirement: requirement, Commit: commit,
		Digest: ci.DigestOf(commit)}
}

// wantRefusal fails the test unless the answer, status and body, is the refusal 403 {"reason":"<code>"}.
func wantRefusal(t *testing.T, status int, body []byte, code string) {
	t.Helper()
	if status != http.StatusForbidden || string(body) != `{"reason":"`+code+`"}` {
		t.Fatalf("the answer is %d %s, want 403 %s", status, body, code)
	}
}

// callerOf returns a caller that stamps as svc with key, as an origin or not, holding svc's proof bundle from
// the demo's material when it has one and the deployer's operation table: what an attacker holding key holds.
func (d *demo) callerOf(svc string, key keys.Private, origin bool, ext verify.Extensions) *paztporthttp.Caller {
	d.t.Helper()
	table, err := policy.LoadOperationTable(filepath.Join(d.policyDir, "ops-deployer.json"))
	if err != nil {
		d.t.Fatal(err)
	}
	// A service the policy does not know has no bundle, so its calls carry no proof.
	bundle, _ := policy.LoadProofBundleFile(filepath.Join(d.policyDir, "proofs-"+svc+".json"))
	return &paztporthttp.Caller{
		Stamper: &stamp.Stamper{Svc: svc, Inst: svc + "-x", Key: key, Origin: origin,
			NewRID: func() string { return "rid-" + svc + "-" + strings.Repeat("0", 16) }, Now: d.clock.now},
		Bundle:     bundle,
		Operations: map[string]policy.OperationTable{"deployer": table},
		Extensions: ext,
	}
}

// send sends the stamped call out to the deployer, with body, and returns the deployer's answer.
func (d *demo) send(out paztporthttp.Outbound, target string, body []byte) (int, []byte) {
	d.t.Helper()
	headers := map[string]string{}
	for _, h := range out.Headers {
		headers[h.Name] = h.Value
	}
	return post(d.t, d.deployURL+target, body, headers)
}
