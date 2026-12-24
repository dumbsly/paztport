// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Command service runs one of the demo's four services, named by -name: webhook, ci, approval or deployer.
//
//	service -name deployer -listen :8080 -keys out/keys -policy out/policy -origins webhook,approval \
//	    -deploy-credential out/secrets/deploy-credential
//
// -keys is the directory the keygen writes and -policy the one the policy tool writes. -origins lists the
// services that may start a request tree: the first node of each route in the mesh's paths.yaml. A service that
// calls another is given its base URL, -ci or -deployer. webhook reads the secret it shares with GitHub from the
// file -webhook-secret names, and deployer its credential from the file -deploy-credential names; neither is
// ever logged or returned.
package main

import (
	"context"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/approval"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/ci"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/deployer"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/mesh"
	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/webhook"
)

func main() {
	name := flag.String("name", "", "the service to run: webhook, ci, approval or deployer")
	listen := flag.String("listen", ":8080", "the address to listen on")
	keysDir := flag.String("keys", "", "the directory the keygen writes")
	policyDir := flag.String("policy", "", "the directory the policy tool writes")
	origins := flag.String("origins", "", "the services that may start a request tree, separated by commas")
	ciURL := flag.String("ci", "", "the base URL of ci, for webhook")
	deployerURL := flag.String("deployer", "", "the base URL of deployer, for ci and approval")
	secretFile := flag.String("webhook-secret", "", "the file holding the secret webhook shares with GitHub")
	credentialFile := flag.String("deploy-credential", "", "the file holding deployer's credential")
	flag.Parse()

	cfg := mesh.Config{
		KeysDir:   *keysDir,
		PolicyDir: *policyDir,
		Origins:   strings.Split(*origins, ","),
		Addresses: map[string]string{"ci": *ciURL, "deployer": *deployerURL},
	}
	handler, err := build(*name, cfg, *secretFile, *credentialFile)
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *listen, Handler: handler, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

// build loads the named service's material and returns its handler.
func build(name string, cfg mesh.Config, secretFile, credentialFile string) (http.Handler, error) {
	switch name {
	case "webhook":
		secret, err := mesh.ReadSecret(secretFile)
		if err != nil {
			return nil, err
		}
		hop, err := mesh.Load(webhook.Role, cfg)
		if err != nil {
			return nil, err
		}
		return webhook.New(hop, secret)
	case "ci":
		hop, err := mesh.Load(ci.Role, cfg)
		if err != nil {
			return nil, err
		}
		return ci.New(hop).Handler()
	case "approval":
		hop, err := mesh.Load(approval.Role, cfg)
		if err != nil {
			return nil, err
		}
		return approval.New(hop).Handler(), nil
	case "deployer":
		credential, err := mesh.ReadSecret(credentialFile)
		if err != nil {
			return nil, err
		}
		hop, err := mesh.Load(deployer.Role, cfg)
		if err != nil {
			return nil, err
		}
		service, err := deployer.New(hop, credential)
		if err != nil {
			return nil, err
		}
		return service.Handler()
	}
	return nil, errors.New("service: -name must be webhook, ci, approval or deployer")
}
