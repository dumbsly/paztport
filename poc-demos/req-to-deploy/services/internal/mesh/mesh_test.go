// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package mesh_test

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/keys"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/approval"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/deployer"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/meshtest"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/webhook"
)

// configOf returns the configuration that loads m at the time it was made.
func configOf(m *meshtest.Material) mesh.Config {
	return mesh.Config{
		KeysDir: m.KeysDir, PolicyDir: m.PolicyDir, Origins: m.Origins,
		Addresses: map[string]string{"ci": "http://ci.invalid", "deployer": "http://deployer.invalid"},
		Now:       func() int64 { return meshtest.Now },
		Log:       slog.New(slog.DiscardHandler),
	}
}

// TestEachServiceLoadsTheMaterialOfTheCommittedPolicy loads all four services on material made from the
// committed paths.yaml and operation tables: every table a service holds is covered by the signed root.
func TestEachServiceLoadsTheMaterialOfTheCommittedPolicy(t *testing.T) {
	m := meshtest.New(t, meshtest.PolicyDir(t))
	for _, role := range []mesh.Role{webhook.Role, ci.Role, approval.Role, deployer.Role} {
		if _, err := mesh.Load(role, configOf(m)); err != nil {
			t.Errorf("%s: %v", role.Service, err)
		}
	}
}

// TestAServiceDoesNotStartOnMaterialThatWouldFail refuses, at load, material with one fault: a private key
// that is another service's, a pin that signed nothing, another service's proof bundle, an operation table
// changed after the root was signed, a file that is missing, a TLS key that is missing or another certificate's,
// material past its notAfter, and no address for a service it calls. No refusal quotes a key.
func TestAServiceDoesNotStartOnMaterialThatWouldFail(t *testing.T) {
	copyFile := func(t *testing.T, from, to string) {
		t.Helper()
		b, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(to, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for name, fault := range map[string]func(t *testing.T, m *meshtest.Material, cfg *mesh.Config){
		"another service's private key": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			copyFile(t, filepath.Join(m.KeysDir, "ci.key"), filepath.Join(m.KeysDir, "deployer.key"))
		},
		"a pin that signed nothing": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			other, err := keys.Generate()
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(m.KeysDir, "policy.pub"), []byte(other.Public().Text()), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"another service's proof bundle": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			copyFile(t, filepath.Join(m.PolicyDir, "proofs-ci.json"), filepath.Join(m.PolicyDir, "proofs-deployer.json"))
		},
		"an operation table changed after signing": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			path := filepath.Join(m.PolicyDir, "ops-deployer.json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			// The two operations swap names, so the path that deploys to production would run as deployStaging,
			// the operation ci's route reaches.
			changed := bytes.ReplaceAll(b, []byte("deployStaging"), []byte("deployX"))
			changed = bytes.ReplaceAll(changed, []byte("deployProd"), []byte("deployStaging"))
			changed = bytes.ReplaceAll(changed, []byte("deployX"), []byte("deployProd"))
			if bytes.Equal(changed, b) {
				t.Fatal("the table was not changed")
			}
			if err := os.WriteFile(path, changed, 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"no root": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			if err := os.Remove(filepath.Join(m.PolicyDir, "root.json")); err != nil {
				t.Fatal(err)
			}
		},
		"no TLS key": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			if err := os.Remove(filepath.Join(m.TLSDir(), "deployer.key")); err != nil {
				t.Fatal(err)
			}
		},
		"another service's TLS key": func(t *testing.T, m *meshtest.Material, _ *mesh.Config) {
			copyFile(t, filepath.Join(m.TLSDir(), "ci.key"), filepath.Join(m.TLSDir(), "deployer.key"))
		},
		"material past its notAfter": func(_ *testing.T, _ *meshtest.Material, cfg *mesh.Config) {
			cfg.Now = func() int64 { return meshtest.Now + 3600001 }
		},
	} {
		t.Run(name, func(t *testing.T) {
			m := meshtest.New(t, meshtest.PolicyDir(t))
			cfg := configOf(m)
			fault(t, m, &cfg)
			_, err := mesh.Load(deployer.Role, cfg)
			if err == nil {
				t.Fatal("the deployer loaded")
			}
			for svc, key := range m.Keys {
				if strings.Contains(err.Error(), key.Text()) || strings.Contains(err.Error(), key.Public().Text()) {
					t.Errorf("the refusal quotes the key of %s", svc)
				}
			}
		})
	}

	m := meshtest.New(t, meshtest.PolicyDir(t))
	cfg := configOf(m)
	cfg.Addresses = map[string]string{"ci": "http://ci.invalid"}
	if _, err := mesh.Load(ci.Role, cfg); err == nil {
		t.Error("ci loaded with no address for the deployer")
	}
}

// TestAHandlerImplementsExactlyTheTablesOperations refuses a handler that leaves out an operation of the
// service's table, adds one the table does not name, or needs facts at a service that does not act on intent;
// and an origin, which serves no operation.
func TestAHandlerImplementsExactlyTheTablesOperations(t *testing.T) {
	m := meshtest.New(t, meshtest.PolicyDir(t))
	load := func(role mesh.Role) *mesh.Hop {
		hop, err := mesh.Load(role, configOf(m))
		if err != nil {
			t.Fatal(err)
		}
		return hop
	}
	serve := func(context.Context, mesh.Request) mesh.Answer { return mesh.Answer{Status: 204} }
	both := map[string]mesh.Operation{"deployStaging": {Serve: serve}, "deployProd": {Serve: serve}}
	if _, err := load(deployer.Role).Handler(both); err != nil {
		t.Fatalf("the table's two operations: %v", err)
	}
	for name, tc := range map[string]struct {
		role mesh.Role
		ops  map[string]mesh.Operation
	}{
		"one left out":                {deployer.Role, map[string]mesh.Operation{"deployStaging": {Serve: serve}}},
		"one the table lacks":         {deployer.Role, map[string]mesh.Operation{"deployStaging": {Serve: serve}, "deployAnywhere": {Serve: serve}}},
		"one with no code":            {deployer.Role, map[string]mesh.Operation{"deployStaging": {Serve: serve}, "deployProd": {}}},
		"facts needed without intent": {ci.Role, map[string]mesh.Operation{"build": {Needs: []string{"commit"}, Serve: serve}}},
		"an origin":                   {webhook.Role, map[string]mesh.Operation{}},
	} {
		if _, err := load(tc.role).Handler(tc.ops); err == nil {
			t.Errorf("%s: the handler was made", name)
		}
	}
}
