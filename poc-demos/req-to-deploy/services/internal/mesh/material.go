// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package mesh

import (
	"fmt"
	"log/slog"
	"net/http"
	"path/filepath"
	"time"

	"github.com/dumbsly/paztport/poc-sdks/go/intent"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/paztporthttp"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// Role is what the program says of one service, as distinct from what its deployment configures.
type Role struct {
	// Service is the service's policy name.
	Service string
	// Origin reports whether the service is an entry point, which starts request trees and receives no
	// stamped request. A service that is no origin serves the operations of its own operation table.
	Origin bool
	// Calls are the services this one calls. It holds each one's operation table, so a call names its operation.
	Calls []string
	// Intent reports whether the service acts on intent: an origin that states facts, or a receiver that
	// requires them.
	Intent bool
}

// Config is what a deployment configures for one service.
type Config struct {
	// KeysDir is the directory the keygen writes: <service>.key, policy.pub and keyring.json, and under tls the
	// service's certificate and key and the CA's certificate.
	KeysDir string
	// PolicyDir is the directory the policy tool writes: root.json, proofs-<service>.json and ops-<service>.json.
	PolicyDir string
	// Origins are the services that may start a request tree: the first node of each route the mesh allows.
	Origins []string
	// Addresses maps each service this one calls to its base URL, such as https://127.0.0.1:8443. The host is
	// where to connect; the certificate there must be the service's.
	Addresses map[string]string
	// Now is the clock, in milliseconds since the Unix epoch; nil is the system's.
	Now func() int64
	// Log takes one line for each request refused; nil is slog's default.
	Log *slog.Logger
	// Demo keeps the last request the service received and the last call it sent, for the demo's endpoints that
	// stage an attack with them. It is off in any other use.
	Demo bool
}

// RunWindowMs is how long after an origin's stamp a chain that starts with it is accepted, in milliseconds: 30
// seconds, the Java mesh's setting. The call window, which bounds the last stamp's age, stays the spec's 5 seconds.
const RunWindowMs = 30000

// Load loads the material cfg names for the service role describes, checks it, and returns the service's hop.
// A service must not start on material that would fail at its first request, so Load refuses a key, pin,
// keyring, root, proof bundle or operation table that does not read; a keyring or root that does not verify
// under the pin or is past its notAfter; a keyring that does not hold the private key's public half as this
// service's key; a bundle that is another service's; and an operation table, its own or a receiver's, that
// the signed root does not cover; and a TLS identity that does not load. No refusal quotes a key.
func Load(role Role, cfg Config) (*Hop, error) {
	now := cfg.Now
	if now == nil {
		now = func() int64 { return time.Now().UnixMilli() }
	}
	key, err := keys.LoadPrivate(filepath.Join(cfg.KeysDir, role.Service+".key"))
	if err != nil {
		return nil, err
	}
	pin, err := keys.LoadPin(filepath.Join(cfg.KeysDir, "policy.pub"))
	if err != nil {
		return nil, err
	}
	keyring, err := policy.LoadKeyringFile(filepath.Join(cfg.KeysDir, "keyring.json"))
	if err != nil {
		return nil, err
	}
	root, err := policy.LoadRootFile(filepath.Join(cfg.PolicyDir, "root.json"))
	if err != nil {
		return nil, err
	}
	var acts []string
	if role.Intent {
		acts = []string{intent.Name}
	}
	ext, err := verify.NewExtensions(acts)
	if err != nil {
		return nil, err
	}
	// A request tree here is one or two calls and takes well under a second. An origin stays usable for RunWindowMs
	// all the same, and the nonce cache remembers a key for as long as that origin can be presented.
	pinned, err := verify.Pinned([]policy.KeyringFile{keyring}, []policy.Root{root}, pin, verify.Config{
		AllowedOrigins: cfg.Origins,
		Nonces:         verify.NewMemoryNonceCache(verify.NonceTTLFor(verify.CallMaxAgeMs, RunWindowMs)),
		Now:            now,
		CallMaxAgeMs:   verify.CallMaxAgeMs,
		RunMaxAgeMs:    RunWindowMs,
		Extensions:     ext,
	})
	if err != nil {
		return nil, err
	}
	if pinned.Keyrings[0].Keys[role.Service] != key.Public() {
		return nil, fmt.Errorf("mesh: the keyring does not hold the private key's public half as the key of %s",
			role.Service)
	}
	bundle, err := policy.LoadProofBundleFile(filepath.Join(cfg.PolicyDir, "proofs-"+role.Service+".json"))
	if err != nil {
		return nil, err
	}
	if bundle.Service != role.Service {
		return nil, fmt.Errorf("mesh: the proof bundle is not the bundle of %s", role.Service)
	}
	table := func(service string) (policy.OperationTable, error) {
		t, err := policy.LoadOperationTable(filepath.Join(cfg.PolicyDir, "ops-"+service+".json"))
		if err != nil {
			return policy.OperationTable{}, err
		}
		if t.Service != service || !t.CoveredBy(bundle, []policy.Root{root}) {
			return policy.OperationTable{}, fmt.Errorf(
				"mesh: the signed root does not cover the operation table held for %s", service)
		}
		return t, nil
	}
	identity, err := LoadIdentity(filepath.Join(cfg.KeysDir, "tls"), role.Service)
	if err != nil {
		return nil, err
	}
	h := &Hop{
		service:   role.Service,
		intent:    role.Intent,
		verifier:  verify.New(pinned),
		identity:  identity,
		addresses: cfg.Addresses,
		clients:   map[string]*http.Client{},
		log:       cfg.Log,
		demo:      cfg.Demo,
	}
	if h.log == nil {
		h.log = slog.Default()
	}
	stamper := &stamp.Stamper{Svc: role.Service, Inst: role.Service + "-1", Key: key, Origin: role.Origin,
		NewRID: newRID, Now: now}
	h.caller = &paztporthttp.Caller{Stamper: stamper, Bundle: bundle, Verifier: h.verifier,
		Operations: map[string]policy.OperationTable{}}
	for _, service := range role.Calls {
		if cfg.Addresses[service] == "" {
			return nil, fmt.Errorf("mesh: no address is configured for %s, which %s calls", service, role.Service)
		}
		if h.caller.Operations[service], err = table(service); err != nil {
			return nil, err
		}
		h.clients[service] = identity.Client(service)
	}
	if !role.Origin {
		own, err := table(role.Service)
		if err != nil {
			return nil, err
		}
		h.table, h.stamper = &own, stamper
	}
	return h, nil
}
