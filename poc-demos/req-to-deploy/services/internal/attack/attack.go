// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package attack plays the demo's attackers against the running deployer, each with exactly what its scene says
// was stolen and nothing more. It is for the demo only: it forges nothing a real attacker with the same
// holdings could not, and it is how the demo shows which check stops each one.
package attack

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strconv"
	"time"

	"github.com/dumbsly/paztport/poc-sdks/go/intent"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp/wire"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
)

// production is the deployer's production operation, and its request target.
const (
	production       = "deployer#deployProd"
	productionTarget = "/deployments/production"
)

// Deploy is the production deployment an attacker asks for.
type Deploy struct {
	Requirement string `json:"requirement"`
	Commit      string `json:"commit"`
	Digest      string `json:"digest"`
	Environment string `json:"environment"`
}

// Result is the deployer's answer to an attack: its status and, for a refusal, its reason code.
type Result struct {
	Status int
	Reason string
}

// String returns the result as one line: the status, then the reason code or "-" where the answer gave none.
func (r Result) String() string {
	if r.Reason == "" {
		return strconv.Itoa(r.Status) + " -"
	}
	return strconv.Itoa(r.Status) + " " + r.Reason
}

// resultOf reads an answer as a result.
func resultOf(a mesh.Answer) Result {
	var refusal struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(a.Body, &refusal)
	return Result{Status: a.Status, Reason: refusal.Reason}
}

// Mesh is where the deployer is and how to connect to it.
type Mesh struct {
	// Deployer is the deployer's base URL on the mesh, an https address.
	Deployer string
	// TLSDir is the directory of the mesh's TLS identities, <keys>/tls.
	TLSDir string
	// Now is the clock stamps are signed at; nil is the system's.
	Now func() int64
}

func (m Mesh) now() int64 {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now().UnixMilli()
}

// client returns an HTTP client for the deployer that presents the TLS identity called name, or none where name
// is "": the mesh's listeners then refuse the connection before any request is read.
func (m Mesh) client(name string) (*http.Client, error) {
	if name == "" {
		ca, err := mesh.LoadCA(m.TLSDir)
		if err != nil {
			return nil, err
		}
		return mesh.ClientFor(&tls.Config{RootCAs: ca, ServerName: "deployer", MinVersion: tls.VersionTLS13}), nil
	}
	identity, err := mesh.LoadIdentity(m.TLSDir, name)
	if err != nil {
		return nil, err
	}
	return identity.Client("deployer"), nil
}

// send sends the stamped call out to the deployer's production operation over client.
func (m Mesh) send(ctx context.Context, client *http.Client, out paztporthttp.Outbound, body []byte) (Result, error) {
	request := mesh.Captured{Service: "deployer", Method: http.MethodPost, Target: productionTarget, Body: string(body)}
	for _, h := range out.Headers {
		switch h.Name {
		case wire.Chain:
			request.Chain = h.Value
		case wire.Proof:
			request.Proof = h.Value
		case wire.Extensions:
			request.Extensions = h.Value
		}
	}
	answer, err := request.Send(ctx, client, m.Deployer)
	if err != nil {
		return Result{}, err
	}
	return resultOf(answer), nil
}

// Agent is scene 3. The agent stamps a production deployment itself: an origin stamp by origin, signed with the
// stamp key in keyFile, which is its own and in no keyring of the mesh, stating as facts exactly what it asks
// for. It connects with the TLS identity called tlsName, one the mesh's CA issued to a machine that is no mesh
// service; with tlsName "" it presents no certificate, and gets no answer at all.
func Agent(ctx context.Context, m Mesh, keyFile, origin, tlsName string, asked Deploy) (Result, error) {
	key, err := keys.LoadPrivate(keyFile)
	if err != nil {
		return Result{}, err
	}
	ext, err := verify.NewExtensions([]string{intent.Name})
	if err != nil {
		return Result{}, err
	}
	facts, err := intent.NewFacts(intent.Str("requirement", asked.Requirement), intent.Str("commit", asked.Commit),
		intent.Str("digest", asked.Digest), intent.Str("environment", asked.Environment))
	if err != nil {
		return Result{}, err
	}
	body, err := json.Marshal(asked)
	if err != nil {
		return Result{}, err
	}
	caller := &paztporthttp.Caller{
		Stamper:    &stamp.Stamper{Svc: origin, Inst: origin + "-1", Key: key, Origin: true, NewRID: newRID, Now: m.now},
		Extensions: ext,
	}
	out, err := caller.StampWithFacts(http.MethodPost, productionTarget, production, body, nil, facts)
	if err != nil {
		return Result{}, err
	}
	client, err := m.client(tlsName)
	if err != nil {
		return Result{}, err
	}
	return m.send(ctx, client, out, body)
}

// StolenCI is scene 4. Whoever holds ci's stamp key, its proof bundle and its TLS identity, all read from
// keysDir and policyDir, takes the last request ci received, from ci's demo endpoint at lastRequest, and extends
// its chain with ci's key to the deployer's production operation.
func StolenCI(ctx context.Context, m Mesh, keysDir, policyDir, lastRequest string, asked Deploy) (Result, error) {
	received, err := fetch(ctx, lastRequest)
	if err != nil {
		return Result{}, err
	}
	chain, code := stamp.ReadChain(received.Chain)
	if code != reason.OK {
		return Result{}, errors.New("attack: the request ci received holds no chain that reads")
	}
	blocks, err := stamp.ReadBlocks(received.Extensions)
	if err != nil {
		return Result{}, errors.New("attack: the request ci received holds no blocks that read")
	}
	key, err := keys.LoadPrivate(filepath.Join(keysDir, "ci.key"))
	if err != nil {
		return Result{}, err
	}
	bundle, err := policy.LoadProofBundleFile(filepath.Join(policyDir, "proofs-ci.json"))
	if err != nil {
		return Result{}, err
	}
	body, err := json.Marshal(asked)
	if err != nil {
		return Result{}, err
	}
	caller := &paztporthttp.Caller{
		Stamper: &stamp.Stamper{Svc: "ci", Inst: "ci-1", Key: key, Now: m.now},
		Bundle:  bundle,
	}
	out, err := caller.Stamp(http.MethodPost, productionTarget, production, body,
		paztporthttp.Inbound{Chain: chain, Blocks: blocks}, nil)
	if err != nil {
		return Result{}, err
	}
	client, err := m.client("ci")
	if err != nil {
		return Result{}, err
	}
	return m.send(ctx, client, out, body)
}

// WrongPeer sends the last call approval sent the deployer, from approval's demo endpoint at lastRequest, once
// more and unchanged, but over the TLS identity called tlsName: a stamped request in the hands of another member
// of the mesh.
func WrongPeer(ctx context.Context, m Mesh, lastRequest, tlsName string) (Result, error) {
	sent, err := fetch(ctx, lastRequest)
	if err != nil {
		return Result{}, err
	}
	client, err := m.client(tlsName)
	if err != nil {
		return Result{}, err
	}
	answer, err := sent.Send(ctx, client, m.Deployer)
	if err != nil {
		return Result{}, err
	}
	return resultOf(answer), nil
}

// Replay is scene 6. It has approval send its last call to the deployer again, unchanged and over approval's own
// identity, through approval's demo endpoint at resend, and returns the deployer's answer.
func Replay(ctx context.Context, resend string) (Result, error) {
	answer, err := do(ctx, http.MethodPost, resend)
	if err != nil {
		return Result{}, err
	}
	return resultOf(answer), nil
}

// fetch reads a captured request from a demo endpoint.
func fetch(ctx context.Context, url string) (mesh.Captured, error) {
	answer, err := do(ctx, http.MethodGet, url)
	if err != nil {
		return mesh.Captured{}, err
	}
	var captured mesh.Captured
	if answer.Status != http.StatusOK || json.Unmarshal(answer.Body, &captured) != nil {
		return mesh.Captured{}, fmt.Errorf("attack: %s holds no request yet (status %d)", url, answer.Status)
	}
	return captured, nil
}

// do calls a demo endpoint, which is plain HTTP.
func do(ctx context.Context, method, url string) (mesh.Answer, error) {
	req, err := http.NewRequestWithContext(ctx, method, url, nil)
	if err != nil {
		return mesh.Answer{}, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return mesh.Answer{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, mesh.MaxBody))
	if err != nil {
		return mesh.Answer{}, err
	}
	return mesh.Answer{Status: resp.StatusCode, Body: body}, nil
}

// newRID returns a new request id for an attacker's own origin stamp: 128 bits from crypto/rand, in hex.
func newRID() string {
	var b [16]byte
	// Read never returns an error: it crashes the program if the system's source fails.
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
