// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Command attack plays one of the demo's attackers against the running deployer and prints the deployer's
// answer on one line: the HTTP status, then the reason code, or "-" where the answer gave none.
//
//	attack agent       the agent stamps a production deployment itself, with its own key (scene 3)
//	attack stolen-ci   ci's key and identity extend a genuine build's chain to production (scene 4)
//	attack wrong-peer  approval's last stamped call, sent by another member of the mesh
//	attack replay      approval's last stamped call, sent again by approval (scene 6)
//
// It exits 0 when the deployer answered, whatever the answer, 1 when it got none, such as a TLS handshake the
// deployer refused, and 2 for a command line it cannot read. It is for the demo only.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/dumbsly/paztport/poc-demos/req-to-deploy/services/internal/attack"
)

const usage = `Usage: attack COMMAND [flags]

  agent       -deployer URL -keys DIR -key FILE [-origin session] [-tls-name NAME]
              -requirement ID -commit ID -digest DIGEST
  stolen-ci   -deployer URL -keys DIR -policy DIR -last-request URL
              -requirement ID -commit ID -digest DIGEST
  wrong-peer  -deployer URL -keys DIR -last-request URL -tls-name NAME
  replay      -resend URL

-keys is the directory the keygen writes; the TLS identities are read from its tls directory.
-last-request and -resend are demo endpoints of ci and approval, started with -demo-listen.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	flags := flag.NewFlagSet("attack "+os.Args[1], flag.ExitOnError)
	flags.Usage = func() {
		fmt.Fprint(flags.Output(), usage, "\nFlags:\n")
		flags.PrintDefaults()
	}
	deployer := flags.String("deployer", "", "the deployer's base URL on the mesh, https")
	keysDir := flags.String("keys", "", "the directory the keygen writes")
	policyDir := flags.String("policy", "", "the directory the policy tool writes")
	keyFile := flags.String("key", "", "the agent's own stamp key file")
	origin := flags.String("origin", "session", "the origin the agent stamps as")
	tlsName := flags.String("tls-name", "", "the TLS identity to connect with; none presents no certificate")
	lastRequest := flags.String("last-request", "", "the demo endpoint that hands back a stamped request")
	resend := flags.String("resend", "", "approval's demo endpoint that sends its last call again")
	requirement := flags.String("requirement", "", "the requirement to deploy for")
	commit := flags.String("commit", "", "the commit to deploy")
	digest := flags.String("digest", "", "the image digest to deploy")
	_ = flags.Parse(os.Args[2:])

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	mesh := attack.Mesh{Deployer: *deployer, TLSDir: filepath.Join(*keysDir, "tls")}
	asked := attack.Deploy{Requirement: *requirement, Commit: *commit, Digest: *digest, Environment: "production"}
	var result attack.Result
	var err error
	switch os.Args[1] {
	case "agent":
		result, err = attack.Agent(ctx, mesh, *keyFile, *origin, *tlsName, asked)
	case "stolen-ci":
		result, err = attack.StolenCI(ctx, mesh, *keysDir, *policyDir, *lastRequest, asked)
	case "wrong-peer":
		result, err = attack.WrongPeer(ctx, mesh, *lastRequest, *tlsName)
	case "replay":
		result, err = attack.Replay(ctx, *resend)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "no answer:", err)
		os.Exit(1)
	}
	fmt.Println(result)
}
