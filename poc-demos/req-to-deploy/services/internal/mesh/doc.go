// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package mesh is what the four services share: loading one service's policy material from the directories
// the keygen and the policy tool write, and the adapter between net/http and the Go SDK, which sends nothing
// itself. A [Hop] is one service's side of Paztport. It verifies each request an operation receives before the
// operation runs, attests the operation's answer, stamps the service's own calls and checks their answers.
//
// Every hop enforces: a request that fails verification is refused with its reason code and reaches no
// operation. Every call between services is over mutual TLS under the mesh's CA, and a receiver takes the peer
// from the client's certificate, so a stamped request is accepted only from the service that signed its last
// stamp, and a refusal names the peer that sent the request.
//
// The demo's endpoints (see [Captured]) are off unless a service is started for the demo. They hand out stamped
// requests and send one again, which is what the demo's attacks start from; a deployment has no use for them.
package mesh
