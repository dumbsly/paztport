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
	"strconv"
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

// The faults a recorder can put between its service and the caller, one request at a time.
const (
	lostBefore = "the connection drops before the service reads the request"
	lostAfter  = "the service answers, and the connection drops before the answer leaves"
	unattested = "the answer arrives without its attestation"
	brokenTo   = "the service answers, and the answer arrives as a 500"
)

// recorder records every exchange of the handler it stands in front of, and can fail the next one.
type recorder struct {
	next http.Handler

	mu    sync.Mutex
	seen  []exchange
	fault string // the fault of the next request, "" for none
}

// failNext has the recorder put fault on the next request it is sent.
func (rec *recorder) failNext(fault string) {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	rec.fault = fault
}

func (rec *recorder) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rec.mu.Lock()
	fault := rec.fault
	rec.fault = ""
	rec.mu.Unlock()
	body, _ := io.ReadAll(r.Body)
	if fault == lostBefore {
		// The server closes the connection with no answer; nothing is recorded, as nothing was served.
		panic(http.ErrAbortHandler)
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	answer := httptest.NewRecorder()
	rec.next.ServeHTTP(answer, r)
	rec.mu.Lock()
	rec.seen = append(rec.seen, exchange{method: r.Method, target: r.RequestURI, header: r.Header.Clone(),
		body: body, status: answer.Code, answer: answer.Body.Bytes(),
		attested: answer.Header().Get(wire.Response) != ""})
	rec.mu.Unlock()
	switch fault {
	case lostAfter:
		panic(http.ErrAbortHandler)
	case brokenTo:
		w.WriteHeader(http.StatusInternalServerError)
		return
	case unattested:
		answer.Header().Del(wire.Response)
	}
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

// logged collects what the services log, so a test can read it.
type logged struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *logged) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *logged) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// demo is the four services, running in process on material of the committed mesh policy: ci and the deployer
// behind mutual TLS, webhook's and approval's outside endpoints over plain HTTP, and each demo handler on a
// plain listener of its own.
type demo struct {
	t                                         *testing.T
	clock                                     *clock
	keysDir, policyDir                        string
	webhookURL, ciURL, approvalURL, deployURL string
	ciDemoURL, approvalDemoURL, deployDemoURL string
	ci                                        *ci.Service
	deployer                                  *deployer.Service
	atCI, atDeployer                          *recorder
	log                                       *logged
}

// startDemo makes material from the committed policy and starts the four services on it, their clocks held at
// the time the material is made.
func startDemo(t *testing.T) (*demo, *meshtest.Material) {
	t.Helper()
	m := meshtest.New(t, meshtest.PolicyDir(t))
	held := &clock{}
	held.ms.Store(meshtest.Now)
	d := start(t, m.KeysDir, m.PolicyDir, m.Origins, held.now, true)
	d.clock = held
	return d, m
}

// start starts the four services on the material in keysDir and policyDir, each loading its own as a process
// would, in the order their addresses need: the deployer, then its callers. Where forDemo, they keep what the
// demo's endpoints hand out.
func start(t *testing.T, keysDir, policyDir string, origins []string, now func() int64, forDemo bool) *demo {
	t.Helper()
	d := &demo{t: t, keysDir: keysDir, policyDir: policyDir, log: &logged{}}
	load := func(role mesh.Role) *mesh.Hop {
		hop, err := mesh.Load(role, mesh.Config{
			KeysDir: keysDir, PolicyDir: policyDir, Origins: origins, Now: now,
			Addresses: map[string]string{"ci": d.ciURL, "deployer": d.deployURL},
			Log:       slog.New(slog.NewTextHandler(d.log, nil)),
			Demo:      forDemo,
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
	// A mesh listener: mutual TLS under the mesh's CA, with the service's own certificate.
	serveMesh := func(h http.Handler, hop *mesh.Hop) string {
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = hop.ServerTLS()
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv.URL
	}
	// Nothing a service logs holds a secret or a private key.
	t.Cleanup(func() {
		text := d.log.String()
		for _, secret := range []string{webhookSecret, deployCredential} {
			if strings.Contains(text, secret) {
				t.Error("a service logged a secret")
			}
		}
	})
	must := func(h http.Handler, err error) http.Handler {
		if err != nil {
			t.Fatal(err)
		}
		return h
	}

	var err error
	hop := load(deployer.Role)
	if d.deployer, err = deployer.New(hop, []byte(deployCredential)); err != nil {
		t.Fatal(err)
	}
	d.atDeployer = &recorder{next: must(d.deployer.Handler())}
	d.deployURL = serveMesh(d.atDeployer, hop)
	d.deployDemoURL = serve(d.deployer.Demo())

	hop = load(ci.Role)
	d.ci = ci.New(hop)
	d.atCI = &recorder{next: must(d.ci.Handler())}
	d.ciURL = serveMesh(d.atCI, hop)
	d.ciDemoURL = serve(d.ci.Demo())

	d.webhookURL = serve(must(webhook.New(load(webhook.Role), []byte(webhookSecret))))
	approvals := approval.New(load(approval.Role))
	d.approvalURL = serve(approvals.Handler())
	d.approvalDemoURL = serve(approvals.Demo())
	return d
}

// get reads url over plain HTTP and returns the status and the body of the answer.
func get(t *testing.T, url string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(url)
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

// post sends body to url with headers, over plain HTTP, and returns the status and the body of the answer.
func post(t *testing.T, url string, body []byte, headers map[string]string) (int, []byte) {
	t.Helper()
	status, answer, err := postOver(http.DefaultClient, url, body, headers)
	if err != nil {
		t.Fatal(err)
	}
	return status, answer
}

// postOver sends body to url with headers over client, and returns the status and the body of the answer, or
// the error of a request that got none.
func postOver(client *http.Client, url string, body []byte, headers map[string]string) (int, []byte, error) {
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	answer, err := io.ReadAll(resp.Body)
	return resp.StatusCode, answer, err
}

// as returns an HTTP client for the deployer that presents the TLS identity called name.
func (d *demo) as(name string) *http.Client {
	d.t.Helper()
	identity, err := mesh.LoadIdentity(filepath.Join(d.keysDir, "tls"), name)
	if err != nil {
		d.t.Fatal(err)
	}
	client := identity.Client("deployer")
	d.t.Cleanup(client.CloseIdleConnections)
	return client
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

// pushOf returns the body of a push of commit to the main branch, with members the webhook does not read.
func pushOf(commit string) []byte {
	return []byte(`{"ref":"refs/heads/main","after":"` + commit +
		`","deleted":false,"repository":{"full_name":"demo/shop"}}`)
}

// deliveries numbers the deliveries the tests make, so each has an id of its own.
var deliveries atomic.Int64

// delivery returns the headers GitHub sends with body as an event of the kind given: its signature, the event
// and a delivery id no other delivery has.
func delivery(event string, body []byte) map[string]string {
	return map[string]string{
		webhook.SignatureHeader: githubSignature(webhookSecret, body),
		webhook.EventHeader:     event,
		webhook.DeliveryHeader:  "delivery-" + strconv.FormatInt(deliveries.Add(1), 10),
	}
}

// push delivers a push of commit to main to the webhook, as GitHub delivers it.
func (d *demo) push(commit string) (int, []byte) {
	d.t.Helper()
	body := pushOf(commit)
	return post(d.t, d.webhookURL+"/github", body, delivery("push", body))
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

// send sends the stamped call out to the deployer, with body, over the TLS identity called peer, and returns
// the deployer's answer.
func (d *demo) send(peer string, out paztporthttp.Outbound, target string, body []byte) (int, []byte) {
	d.t.Helper()
	headers := map[string]string{}
	for _, h := range out.Headers {
		headers[h.Name] = h.Value
	}
	status, answer, err := postOver(d.as(peer), d.deployURL+target, body, headers)
	if err != nil {
		d.t.Fatal(err)
	}
	return status, answer
}

// built pushes commit and fails the test unless it was built and its image put on staging.
func (d *demo) built(commit string) {
	d.t.Helper()
	if status, body := d.push(commit); status != http.StatusAccepted {
		d.t.Fatalf("the webhook answered %d %s, want 202", status, body)
	}
}

// last returns the last exchange the recorder saw.
func (rec *recorder) last(t *testing.T) exchange {
	t.Helper()
	seen := rec.exchanges()
	if len(seen) == 0 {
		t.Fatal("the service was sent no request")
	}
	return seen[len(seen)-1]
}
