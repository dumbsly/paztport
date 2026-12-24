// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Command service runs one of the demo's four services, named by -name: webhook, ci, approval or deployer.
//
//	service -name deployer -listen 127.0.0.1:8443 -keys out/keys -policy out/policy -origins webhook,approval \
//	    -deploy-credential out/secrets/deploy-credential
//
// -keys is the directory the keygen writes, TLS identities included, and -policy the one the policy tool writes.
// -origins lists the services that may start a request tree: the first node of each route in the mesh's
// paths.yaml. A service that calls another is given its base URL, -ci or -deployer, an https address: the
// certificate there must be the service's own.
//
// What -listen serves depends on the service. ci and deployer serve the mesh there, over mutual TLS under the
// mesh's CA. webhook and approval serve their callers from outside the mesh there, GitHub and the pipeline, over
// plain HTTP, since neither holds a mesh certificate; in the demo that is localhost.
//
// webhook reads the secret it shares with GitHub from the file -webhook-secret names, and deployer its
// credential from the file -deploy-credential names. Neither is ever logged or returned.
//
// -demo-listen is for the demo only. It serves, over plain HTTP, what the demo reads and what its attacks start
// from: ci's builds and the last request it received, approval's last call and an endpoint that sends it again,
// and deployer's deployments. Without the flag none of that exists.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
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

const usage = `Usage: service -name webhook|ci|approval|deployer -listen ADDR -keys DIR -policy DIR -origins A,B [flags]

  webhook   -ci URL -webhook-secret FILE          serves POST /github over plain HTTP
  ci        -deployer URL                         serves the mesh over mutual TLS
  approval  -deployer URL                         serves POST /checks... over plain HTTP
  deployer  -deploy-credential FILE               serves the mesh over mutual TLS

  -demo-listen ADDR turns on the demo's endpoints, over plain HTTP: for the demo only.

Flags:
`

// served is what a service serves: its handler on -listen, with the TLS settings of a mesh listener or nil for
// plain HTTP, and its demo handler, nil for a service that has none.
type served struct {
	handler http.Handler
	tls     *tls.Config
	demo    http.Handler
}

// options are the command line's settings.
type options struct {
	name, listen, demoListen    string
	keysDir, policyDir, origins string
	ciURL, deployerURL          string
	secretFile, credentialFile  string
}

// config returns the service's configuration. The service keeps requests for the demo's endpoints only when a
// demo listener is asked for.
func (o options) config() mesh.Config {
	return mesh.Config{
		KeysDir:   o.keysDir,
		PolicyDir: o.policyDir,
		Origins:   strings.Split(o.origins, ","),
		Addresses: map[string]string{"ci": o.ciURL, "deployer": o.deployerURL},
		Demo:      o.demoListen != "",
	}
}

// servers loads the service and returns the servers to run: the one on -listen, and the demo's on -demo-listen
// where that is given and the service has demo endpoints. Without -demo-listen nothing serves them.
func (o options) servers() ([]*http.Server, error) {
	s, err := build(o.name, o.config(), o.secretFile, o.credentialFile)
	if err != nil {
		return nil, err
	}
	servers := []*http.Server{{Addr: o.listen, Handler: s.handler, TLSConfig: s.tls, ReadHeaderTimeout: 10 * time.Second}}
	if o.demoListen != "" && s.demo != nil {
		servers = append(servers, &http.Server{Addr: o.demoListen, Handler: s.demo, ReadHeaderTimeout: 10 * time.Second})
	}
	return servers, nil
}

func main() {
	var o options
	flag.StringVar(&o.name, "name", "", "the service to run: webhook, ci, approval or deployer")
	flag.StringVar(&o.listen, "listen", "", "the address to listen on")
	flag.StringVar(&o.demoListen, "demo-listen", "", "the address of the demo's endpoints; none without it")
	flag.StringVar(&o.keysDir, "keys", "", "the directory the keygen writes")
	flag.StringVar(&o.policyDir, "policy", "", "the directory the policy tool writes")
	flag.StringVar(&o.origins, "origins", "", "the services that may start a request tree, separated by commas")
	flag.StringVar(&o.ciURL, "ci", "", "the base URL of ci, for webhook")
	flag.StringVar(&o.deployerURL, "deployer", "", "the base URL of deployer, for ci and approval")
	flag.StringVar(&o.secretFile, "webhook-secret", "", "the file holding the secret webhook shares with GitHub")
	flag.StringVar(&o.credentialFile, "deploy-credential", "", "the file holding deployer's credential")
	flag.Usage = func() {
		fmt.Fprint(flag.CommandLine.Output(), usage)
		flag.PrintDefaults()
	}
	flag.Parse()
	if o.listen == "" {
		flag.Usage()
		os.Exit(2)
	}
	servers, err := o.servers()
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	failed := make(chan error, len(servers))
	for _, srv := range servers {
		go func() {
			if srv.TLSConfig != nil {
				// The certificate and key are in the settings, so no file is named here.
				failed <- srv.ListenAndServeTLS("", "")
			} else {
				failed <- srv.ListenAndServe()
			}
		}()
	}
	select {
	case err := <-failed:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Fatal(err)
		}
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, srv := range servers {
		_ = srv.Shutdown(shutdown)
	}
}

// build loads the named service's material and returns what it serves.
func build(name string, cfg mesh.Config, secretFile, credentialFile string) (served, error) {
	switch name {
	case "webhook":
		secret, err := mesh.ReadSecret(secretFile)
		if err != nil {
			return served{}, err
		}
		hop, err := mesh.Load(webhook.Role, cfg)
		if err != nil {
			return served{}, err
		}
		handler, err := webhook.New(hop, secret)
		return served{handler: handler}, err
	case "ci":
		hop, err := mesh.Load(ci.Role, cfg)
		if err != nil {
			return served{}, err
		}
		service := ci.New(hop)
		handler, err := service.Handler()
		return served{handler: handler, tls: hop.ServerTLS(), demo: service.Demo()}, err
	case "approval":
		hop, err := mesh.Load(approval.Role, cfg)
		if err != nil {
			return served{}, err
		}
		service := approval.New(hop)
		return served{handler: service.Handler(), demo: service.Demo()}, nil
	case "deployer":
		credential, err := mesh.ReadSecret(credentialFile)
		if err != nil {
			return served{}, err
		}
		hop, err := mesh.Load(deployer.Role, cfg)
		if err != nil {
			return served{}, err
		}
		service, err := deployer.New(hop, credential)
		if err != nil {
			return served{}, err
		}
		handler, err := service.Handler()
		return served{handler: handler, tls: hop.ServerTLS(), demo: service.Demo()}, err
	}
	return served{}, errors.New("service: -name must be webhook, ci, approval or deployer")
}
