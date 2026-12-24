// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package mesh is what the four services share: loading one service's policy material from the directories
// the keygen and the policy tool write, and the adapter between net/http and the Go SDK, which sends nothing
// itself. A [Hop] is one service's side of Paztport. It verifies each request an operation receives before the
// operation runs, attests the operation's answer, stamps the service's own calls and checks their answers.
//
// Every hop enforces: a request that fails verification is refused with its reason code and reaches no
// operation. The services speak plain HTTP here, so no hop is given a peer and the peer check does not run: a
// stamped request is accepted from whoever sends it first.
package mesh
