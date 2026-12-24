// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/meshtest"
)

// optionsFor returns the command line of the service called name on material m, with no demo listener.
func optionsFor(t *testing.T, m *meshtest.Material, name string) options {
	t.Helper()
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("a-secret\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return options{
		name: name, listen: "127.0.0.1:0", keysDir: m.KeysDir, policyDir: m.PolicyDir, origins: "webhook,approval",
		ciURL: "https://ci.invalid", deployerURL: "https://deployer.invalid",
		secretFile: secret, credentialFile: secret,
	}
}

// TestWithoutADemoListenerNoServiceHasADemoEndpoint builds each service as the command builds it with no
// -demo-listen: it is configured to keep no request, it runs the one server, and that server answers none of the
// demo's paths. With -demo-listen the services that have demo endpoints run a second server for them, and the
// first still answers none.
func TestWithoutADemoListenerNoServiceHasADemoEndpoint(t *testing.T) {
	m := meshtest.NewAt(t, meshtest.PolicyDir(t), time.Now().UnixMilli())
	demoPaths := map[string]string{
		"/demo/builds": http.MethodGet, "/demo/deployments": http.MethodGet,
		"/demo/last-request": http.MethodGet, "/demo/resend": http.MethodPost,
	}
	wantNoDemoPath := func(name string, h http.Handler) {
		t.Helper()
		for path, method := range demoPaths {
			answer := httptest.NewRecorder()
			h.ServeHTTP(answer, httptest.NewRequest(method, path, nil))
			if answer.Code != http.StatusNotFound {
				t.Errorf("%s answers %s %s with %d, want 404", name, method, path, answer.Code)
			}
		}
	}
	for name, mesh := range map[string]bool{"webhook": false, "ci": true, "approval": false, "deployer": true} {
		o := optionsFor(t, m, name)
		if o.config().Demo {
			t.Errorf("%s is configured for the demo with no -demo-listen", name)
		}
		servers, err := o.servers()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(servers) != 1 || (servers[0].TLSConfig != nil) != mesh {
			t.Fatalf("%s runs %d servers, the first over TLS: %t; want one, over TLS: %t", name, len(servers),
				servers[0].TLSConfig != nil, mesh)
		}
		wantNoDemoPath(name, servers[0].Handler)

		o.demoListen = "127.0.0.1:0"
		if !o.config().Demo {
			t.Errorf("%s is not configured for the demo with -demo-listen", name)
		}
		servers, err = o.servers()
		if err != nil {
			t.Fatalf("%s with a demo listener: %v", name, err)
		}
		if want := map[string]int{"webhook": 1, "ci": 2, "approval": 2, "deployer": 2}[name]; len(servers) != want {
			t.Fatalf("%s with a demo listener runs %d servers, want %d", name, len(servers), want)
		}
		wantNoDemoPath(name+"'s first listener", servers[0].Handler)
		if len(servers) == 2 && servers[1].TLSConfig != nil {
			t.Errorf("%s serves the demo's endpoints over TLS, want plain HTTP", name)
		}
	}
}
