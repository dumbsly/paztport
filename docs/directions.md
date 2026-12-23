# Where this could go

This file collects where Paztport could go beyond this proof of concept. It
builds on [How it works](../README.md#how-it-works) in the README and uses its
terms.

These are design directions, except where a bullet says what is built.

- **Post-quantum, and other signature algorithms.** Every signed object (stamps,
  roots, keyrings, reply certificates, session replies, events) carries an Ed25519
  signature, and the wire format can name no other algorithm. Ed25519 is not
  post-quantum, and it is in neither of the NSA's suites: CNSA 1.0 names P-384
  among curves, and CNSA 2.0 names ML-DSA-87, with LMS and XMSS for firmware. The
  Merkle tree needs no change. Replacing the signatures takes three things.
  - *A name for the algorithm.* A suite tag written with every key, in
    `keyring.json`, the pins and the key files, so that the policy key signs each
    service's algorithm along with its key and a stamp cannot choose its own.
    Signing isn't behind a swap interface yet; that would be a `StampSigner` /
    `StampVerifier` pair.
  - *A chain that carries each signature once.* A stamp's `prev` is the previous
    stamp's whole `sig`, and the chain is base64url-encoded again as a header, so
    a chain of n stamps carries 2n−1 copies of a signature at 16/9 of its size.
    With Ed25519 a copy is about 0.1 KB. With ML-DSA-44 (FIPS 204, 2,420 bytes) it
    is 4.3 KB, so a two-stamp `X-Path-Chain` is about 13 KB, larger than Tomcat's
    default 8 KB header limit; with ML-DSA-87 (4,627 bytes) it is about 25 KB,
    larger than Node's default 16 KiB. Writing `prev` as a hash of the signature
    leaves one copy per stamp. Past that, those limits can be raised, or the chain
    needs a more compact carrier than base64url inside base64url.
  - *The algorithm, with a rule as strict as
    [the Ed25519 one](../poc-sdks/spec/wire.md#signatures).* ML-DSA is the
    lattice-based standard. Hash-based signatures rest on the hash alone: SLH-DSA
    (FIPS 205) is stateless, at ~8–50 KB per signature, which suits a key that
    signs rarely, such as the offline policy key, better than a stamp; XMSS and
    LMS are smaller but stateful, so the signer must persist key state, and
    reusing it is catastrophic. A hybrid, an Ed25519 and a post-quantum signature
    over the same bytes with both required, holds for as long as either algorithm
    does.
- **AI agents and MCP.** For an agent, a path is a sequence of steps
  (`user → orchestrator → subagent → tool`, or
  `read_inbox → summarize → send_email`), and the agent *runtime*, not the model,
  holds the keys and stamps each step. A sensitive MCP server can require a chain
  proving a call began in a user session and went only through approved agents,
  without the client revealing its agent architecture. The MCP chain, the session
  handshake, influence tracking and response attestation are built in the
  TypeScript SDK and [the agents demo](../poc-demos/agents-mcp/README.md), against a
  mock MCP server. Still open: running it in a production agent runtime.
- **Origin intent, further.** The extension `intent` is built: the origin states
  facts about a request in its own block, a receiver whose handler requires a fact
  refuses a request that lacks it, and a handler that compares the fact with its
  request refuses a value that differs ([intent](../poc-sdks/spec/intent.md),
  [limits](limits.md#limits-of-the-concept)). Every hop after the origin reads every
  fact; hiding a fact from the hops that do not need it would take the construction
  of SD-JWT (RFC 9901), one salted digest per fact, and a format change, since the
  item is closed. Also open: a value worked out mid-request, such as a total, signed
  by the service that derived it; the origin's signature crossing the boundary, so a
  partner could compare its request with the facts; the user's own client signing the
  facts, which would also let a receiver apply per-user limits a compromised hop
  could not evade; a detector for withheld calls ("Detecting misuse on allowed
  routes", below); and intent over MCP.
- **Influence carried forward.** Each call could carry the influence its signer
  received as well as the influence it sends, each part committed by the stamp that
  sent it, so a receiver could check that no entry was dropped along the chain. A
  hop could still add content it read off the chain without a label: what shaped its
  own output stays its to declare.
- **Detecting misuse on allowed routes.** Misuse that stays on allowed routes
  refuses nothing, so it sends no event. The chains receivers verify are signed
  evidence of each request's id, route and signers; logged, they are what a detector
  needs, for example to flag a service making more calls than the requests that
  reached it explain.
- **Sidecar meshes.** The peer check reads the sender from mutual TLS ended in the
  service's own process ([limits](limits.md#using-it-soundly)). Behind Istio's or
  Linkerd's per-pod proxy, an SDK could take the peer from the client identity the
  proxy forwards (Envoy's `x-forwarded-client-cert` under Istio, `l5d-client-id`
  under Linkerd), only on connections from the pod's own loopback address, and map
  it to a service name. That
  trusts the proxy to be the only way in, which the deployment would have to enforce
  and the SDK could not check, so it would be a mode a deployment turns on by name.
- **Retries.** Over HTTP a service calls an operation once per request tree, so an
  application's retry of a call that was delivered is refused `REPLAY` by the
  replica that saw it, yet served by any other replica, where the application's
  idempotency handles it ([limits](limits.md#what-adopting-it-costs)). An attempt
  number in the signed stamp, part of the nonce key but not of the delivery key and
  capped by the verifier, would let a caller retry up to that cap on any replica,
  while the application still saw one delivery. A compromised caller could then
  make that many calls per request rather than one. A retried hop that calls onward
  would reuse its onward calls' nonce keys, so either the attempt travels down the
  chain or the receiver's idempotency answers the retry before any onward call.
  Unlike the retry under interrupted work below, which the origin mints, this one is
  the caller's own.
- **A stamp that commits to its proof.** A route's proof travels beside the chain
  and no stamp covers it, so without a peer a verifier cannot tell a signer that
  sent an unproven route from a carrier that dropped the proof, and
  `PATH_NOT_ALLOWED` names no one there
  ([limits](limits.md#using-it-soundly)). A stamp member holding the hash of the
  proof its signer sent, as `ext` holds its block's, would make a missing or
  altered proof a mismatch against the signer's own commitment, and an unproven
  route the signer's doing again. It changes the signed bytes, so it takes a new
  wire version.
- **Revocation before expiry.** A version number in the signed keyring and root
  would let a partner refuse an issue older than the newest it has seen, but only
  once it has seen it ([limits](limits.md#using-it-soundly)). To end the window, the
  policy key could sign, once, a long-lived delegation to an online key that signs
  short-lived statements naming the newest issue, in the manner of OCSP stapling,
  which each side shows in the handshake. The policy key stays offline; the online
  key can say which issue is current, but cannot write a keyring or a route. Stolen,
  it could keep naming an old issue current until the delegation expires.
- **Async boundaries.** Treat a queue like another organisation: attest and
  summarise at enqueue, carry a compact signed commitment plus the broker's message
  ID, and let the message ID replace the timestamp as the anti-replay key. Fan-in
  (joins) is the open frontier and likely needs its own commitment structure.
- **Scale.** A forest of sub-roots partitioned by destination keeps every proof at
  `log(subtree)` no matter how large the global path space gets. It also shrinks the
  blast radius of a policy change to one domain.
- **Interrupted work and race conditions.** A quarantined node can't be trusted to
  hand off its own work. The trusted party is the origin, which can mint a
  retry (the same `rid` and an `attempt` counter, which would need a new field in
  the signed bytes and the nonce key) that a replayer can't forge. The same
  verifiable `rid` could own leases on declared intent keys, giving path-scoped
  concurrency control at the attested boundary.
- **Cross-organisation trust.** Publish signed roots, never trees. An egress
  gateway verifies the internal chain and emits one boundary attestation. The
  boundary attestation is implemented in the Java demo (see
  [the storyline](../poc-demos/java-mesh/README.md#the-support-assistant-storyline)).
  What is still a direction is the rest: an append-only log of roots (in the style
  of Certificate Transparency) lets partners detect an unexpected new root without
  seeing the policy behind it.
