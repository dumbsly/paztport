# Known limits

This is the register of what Paztport does not do on its own. It sets out
[what adopting it costs](#what-adopting-it-costs), then lists what a deployment must
supply for Paztport to hold, what any design of this kind cannot do, and what this
proof of concept leaves out. It uses the terms the README's
[How it works](../README.md#how-it-works) introduces, among them the peer check,
influence and the egress. "The rule" below is
[the owner-aware rule](../README.md#the-owner-aware-rule), and the PSP is the
payment provider in the [Java mesh](../poc-demos/java-mesh/README.md).

## What adopting it costs

Mutual TLS and an allowlist of who may call whom check the last hop: they let
`orders` call `payment`. Paztport also checks the route a request took and, through
the owner-aware rule, whose data shaped it. In the Java mesh it refuses a call from
`orders` to `payment`'s `pay` inside a request that came in through `getOrder`, a
read. It refuses a support ticket asking for Alice's data to go to Mallory, at the
mailer and at the payment provider, though every hop on its way was allowed. An
allowlist lets both through. Some of what the mesh refuses an allowlist refuses
too: `search` calling `payment`, which no route allows
([what the demos show](../README.md#what-the-demos-show)).

What it costs, beyond the mutual TLS and the allowlist:

- **Every service on a route runs an SDK and holds a stamping key.** Each hop signs
  its stamp with a key of its own, beside its TLS key, and whoever holds them is
  that service (see "Key custody is the cluster's" and "A service is whoever holds
  its keys" below). A service that calls another also holds its proof bundle, the
  proofs for the routes whose last call it makes. A service that verifies requests,
  or the responses it gets back, pins the policy key and holds the signed keyring
  and root
  ([who holds what](../poc-sdks/spec/wire.md#proof-bundles-and-who-holds-what),
  [in the Java mesh](../poc-demos/java-mesh/README.md#least-knowledge-who-holds-what)).
- **A policy change rebuilds the tree.** A change to the routes, or to a service's
  operation table, draws a new root under a new `rootId` and new proof bundles, and
  every service that pins the root or holds proofs loads the new ones, in an order
  the deployment coordinates, since a proof from one tree does not prove against the
  other's root
  ([rebuilding](../poc-sdks/spec/wire.md#proof-bundles-and-who-holds-what),
  [the policy tool](../poc-sdks/java/README.md#toolspolicy-tool)).
- **Keyrings and roots need renewing.** The policy tools sign both for 7 days by
  default. The policy owner renews them before then, offline where the policy key is
  kept, and each service loads the renewed files; a service in `enforce` whose
  keyring or root has expired refuses every request `POLICY_EXPIRED`
  ([lifetimes and renewal](../poc-demos/java-mesh/README.md#lifetimes-and-renewal)).
- **Clocks must agree.** A verifier refuses a request whose last stamp is more than
  5 s from its own clock, either way (`CALL_MAX_AGE_MS`), so a caller's clock and
  its receiver's must agree to within that, less the time the call takes
  ([freshness](../poc-sdks/spec/verification.md#freshness-and-replay)).
- **Revocation across a session waits for expiry.** Inside a mesh, with no
  handshake, a verifier trusts only the keyrings and roots it pins, so a leaked
  stamping key or a removed route stops verifying once every verifier has replaced
  its files. A keyring or root shown in a session handshake can be replayed to the
  side that received it until it expires, 7 days by default, so there a leaked key
  or a removed route stays usable that long (see "Revocation takes up to a
  lifetime" below).
- **The policy names every route a request may take**, not only who may call whom,
  and `enforce` refuses a route it leaves out. The on-ramp is `audit` on real
  traffic, to find the retries, health checks and batch jobs it trips; this proof of
  concept has no real traffic, so how often that happens is not measured
  ([modes and rollout](../poc-demos/java-mesh/README.md#modes-and-rollout),
  [measurements](../poc-demos/java-mesh/README.md#measurements)).
- **The peer check needs mutual TLS ended in the service's own process**, so the SDKs
  do not support a sidecar mesh (see "The peer check needs mutual TLS in the
  service's own process" below).
- **Queues, caches and scheduled jobs are out of scope.** They break the model of
  one linear chain (see "Async is out of scope" below).
- **Each request carries and checks more.** In the Java mesh, on one host, `enforce`
  on one hop added about 1.9 ms at the median, for that hop's checks, its signed
  response and its caller's check of that response. The stamps the callers sign are
  in both modes, so not in that figure, and a deployment that verifies at every hop
  pays it at each. At chain depth 2 the request headers come to about 1.7 KB:
  1058 B of chain, 615 B of proof and 111 B of extensions. Both figures were
  measured on version 4 of the protocol and have not been taken again on version 5,
  whose stamps differ in size from those measured
  ([measurements](../poc-demos/java-mesh/README.md#measurements) says how).
- **Replay state is per replica, and a call is made once.** The SDKs' nonce caches
  are in memory, one per replica, so a request sent twice can be served by another
  replica or after a restart, and the receiving application handles that duplicate
  delivery (see "Duplicate delivery is the application's" below). Over HTTP a service
  calls a given receiver, or a given operation of it, at most once per request tree,
  once per item for a keyed operation, for as long as the tree's origin is accepted,
  so an application's retry of a call that was delivered is refused `REPLAY` on the
  replica that saw it
  ([nonce keys](../poc-sdks/spec/verification.md#freshness-and-replay); an attempt
  number is sketched in [where this could go](directions.md)).

## Using it soundly

What Paztport needs from a deployment, and what it deliberately doesn't cover yet.

- **The peer check needs mutual TLS in the service's own process.** A verifier checks
  that the last signer is the transport's authenticated sender (`PEER_MISMATCH`)
  only when it is given one. The Java mesh gives it one: every hop is mutual TLS, and
  `payment` takes the service named in the client certificate as the sender
  ([check 10](../poc-demos/java-mesh/README.md#the-verification-pipeline)). Each
  service that checks a peer terminates TLS in its own process, and the SDK reads
  the peer from the certificate verified there, first-hand. Behind a sidecar mesh
  (Istio's or Linkerd's per-pod proxy), mutual TLS ends at the sidecar and the
  application sees only a local connection, so the peer would be a header the
  sidecar asserts. That is a different trust model, in which the application must be
  reachable only through its sidecar, and the SDKs don't support it today
  ([where this could go](directions.md) sketches what support would take). The
  agents demo runs over stdio, which has no TLS, so there the check is skipped and
  the last signer is known only by its signature
  ([the peer check](../poc-sdks/spec/verification.md#receivers-the-peer-and-attribution)).
- **Who a rejection can blame depends on the peer.** Without one, the instance in a
  stamp is reported by the service that signed it. The responder refuses a container
  that doesn't run the named service, but a compromised service can still name any
  replica of itself. With a peer, a rejection names the sender's own TCP address
  instead, which the responder resolves to a container on the mesh network, so a
  replica can only be blamed for what it sent. That rests on the address being the
  sender's: behind a proxy or NAT it would name the proxy. A certificate is per
  service, not per container, so blaming one container needs per-instance
  certificates; without them the responder still checks that the container runs the
  named service
  ([attribution](../poc-sdks/spec/verification.md#receivers-the-peer-and-attribution)).
- **Rolling a service needs a drain from the deployment.** A service that stops while a caller still holds
  keep-alive connections to it fails the calls sent on them. The deployment supplies the rest: the service keeps
  serving, with `Connection: close` on its responses, for a few seconds after SIGTERM, then shuts down gracefully,
  and the update surges a pod before it removes one. The Spring starter retries, once and freshly stamped, a call
  that failed before its connection was established (a refused or timed-out connect, a failed TLS handshake; a
  call other than GET or HEAD, through the starter's own TLS client, `paztport.tls-bundle`). On HTTP/1.1 a call
  whose connection dies after it was sent is not retried by the starter (the JDK client re-sends only a GET or
  HEAD itself), by design: the receiver may have served it, and a second delivery is the application's to make
  safe. The Java mesh and the Envoy Gateway demo's
  backends do the drain ([rolling a backend](../poc-demos/envoy-gateway/README.md#operating-it)).
- **Key custody is the cluster's.** A Paztport key kept in a Kubernetes Secret is as
  safe as any credential there: anyone who can read that namespace's Secrets, or
  create pods in it (directly or through a Deployment or Job), holds it, as they
  would a database password. Give keys the cluster's usual hardening:
  least-privilege RBAC on reading Secrets and on creating workloads, no
  service-account token in pods that don't call the API, encryption at rest, and
  admission control over what may run. What a stolen key can and cannot do is in "A
  service is whoever holds its keys" below.
- **A binding covers the method, the target and the body, and no header.** Over
  HTTP a stamp's `bind` is the hash of the method, the path with its query, and the
  body. A handler that decides from anything else the request carries, such as
  `Content-Type`, a caller's identity header, a cookie or an idempotency key, acts
  on a value no stamp attests. With a peer only the signer can send the request, so
  the headers are its own; without one, whoever sends a captured request again can
  send it with other headers, and a recorded chain says nothing about the headers
  it arrived with. A value a handler relies on belongs in the body or the path, or
  among the facts the origin states
  ([bindings](../poc-sdks/spec/wire.md#bindings)).
- **Without a peer, only a call's unproven route names a suspect.** A stamp commits
  to the route proof its signer sends with it, and a verifier matches the proof it
  received to that commitment before it judges the route. So a call refused
  `PATH_NOT_ALLOWED` is one its last signer signed, for this receiver, with a proof
  that does not prove its route or with none, and the result names that signer: a
  deployment without in-process mutual TLS can quarantine for it, by the instance
  the signer reports of itself (see "Who a rejection can blame depends on the peer"
  above). The result says the signer signed such a call, not that it sent this copy
  or how many times. Whoever holds a captured call can send it again inside the
  call window. The replica that refused it first answers `REPLAY`, which names no
  one; another replica of the receiver, or the same one after a restart, refuses it
  at the route again and names the signer again. So a responder that counts toward
  a threshold counts distinct `rid`s, not events: a call refused at the route has
  passed the signature checks, so its `rid` is the one its origin signed. An honest
  signer is named as well, when the policy lacks its route or the verifier's pinned
  root is not the one its proof names. Such a deployment can attribute no other
  refusal. A proof dropped or altered on the way is `PROOF_MISMATCH` and names no
  one, since whoever carried the request could have done it. A response's unproven
  route names no one: its last signer signed for no proof. Every refusal by an
  earlier check names no one: for a bad signature, a wrong receiver, an altered
  body, altered blocks or a replay, the name would be unsigned or the genuine stamp
  would belong to another request. With a peer, every result of checks 1 to 12
  names the sender the transport authenticated
  ([attribution](../poc-sdks/spec/verification.md#receivers-the-peer-and-attribution)).
- **Without a peer, a captured request can be sent again.** A stamp is good only for
  its receiver and its request. Where the transport supplies a peer, as the Java mesh
  does with mutual TLS, it is good only on the last signer's own connections: a
  captured request can't be sent again from anywhere else, whatever cache a receiver
  keeps. Without a peer (the agents demo over stdio, or any deployment without
  in-process mutual TLS), anyone holding a captured request can resend it to the
  same receiver within the call window (5 s by default); only the cache of the
  replica that saw the first sending refuses it, and over HTTP another replica can
  serve it.
- **Duplicate delivery is the application's.** The SDKs' caches are in memory, so a
  service run as several replicas, or restarted, can serve a request its signer
  sends twice, as a proxy that retries does. That is duplicate delivery, and the
  receiving application handles it as it handles any retried request, by idempotency
  keyed on the delivery: the verified chain's `rid`, its last signer and the receiver
  its last stamp names (with the operation, when it names one, and the key value of a
  keyed operation) name it, and that stamp's `bind` says which request it was. The
  Java and Go in-mesh receivers hand the application that key
  (`RequestContext.delivery()` and `Accepted.delivery()` in Java,
  `Accepted.Delivery()` in Go)
  ([replicas and duplicates](../poc-sdks/spec/verification.md#freshness-and-replay)).
- **A shared nonce cache is the deployment's to bring.** A service that must also
  hold a compromised caller to each key once per request tree, whatever its replica
  count, can pass its own expiring shared cache to the nonce-cache interface that the
  Java and Go SDKs expose; neither SDK ships one. A cache that cannot answer gives no
  verdict: `enforce` refuses the request 503 and `audit` serves it and records the
  failure ([verification.md](../poc-sdks/spec/verification.md#freshness-and-replay)).
  The TypeScript SDK takes no shared cache because it has none to share: its caches
  are per session, and a session lives on one replica.
- **A signature suite reaches every verifier before any signer.** A key in a suite
  a verifier does not implement verifies nothing there, so a stamp under it is
  `BAD_SIGNATURE`, as a forged one is: no code says that a suite is unknown. With a
  peer that result names the honest sender, and it is one a responder may act on.
  So a service is switched to a key in another suite only once every verifier that
  can receive its stamps implements the suite. At start-up the SDKs treat a pin in
  such a suite in two ways. A service, an egress and a partner do not start on a
  policy pin of their own in one, nor an egress on its partner's. A partner keeps a
  client's pin in one, since a client may move to the suite first, and opens that
  client's sessions unsafe ([suites](../poc-sdks/spec/wire.md#suites)).
- **Revocation takes up to a lifetime.** A keyring or root presented when a
  session opens with a partner (the handshake) stays usable by someone replaying it
  until its `notAfter`, so a leaked service key, or a route removed from a policy,
  can be used at that partner until the keyring or root that names it expires: 7
  days by default. A deployment can shorten that by refusing any keyring or root
  whose `notAfter` is earlier than the latest it has seen per policy key. That holds
  only while every issue's `notAfter` is later than the one before, since a renewal
  can write an earlier one, and nothing signed says which issue is newer. A version
  number in the signed files would order the issues exactly, but the format carries
  none, and either mark is only as good as the receiver's memory: a replica that has
  not yet seen the newer issue, or has restarted since, still takes the old one.
  Ending the window needs the receiver to learn the newest issue from a source it
  trusts ([where this could go](directions.md)). Re-pinning a new policy key ends it
  at once. Choosing the lifetime and running the renewals are the deployment's job.
- **Async is out of scope.** Queues, caches, and scheduled jobs break the
  linear-chain model (see the async direction in
  [where this could go](directions.md)).
- **The rule judges whose data shaped a write, not who may receive it.** A
  hijacked request that read no private data passes the rule whatever destination
  it names. In the demo, who may receive a refund is the PSP's own payer check
  (only a card held by whoever paid for the order, else `NOT_PAYER`), and the PSP
  registers a card's owner only from a charge the shop vouched for and no untrusted
  content shaped. A service whose destinations are not its own records needs a
  check of its own.
- **The rule judges only the influence the request carries.** The service applying
  it (in the Java SDK, through the `PublicWrites` bean) sees that influence only
  where the request's chain passed the live order at that hop. Where it did not,
  because Paztport is off on the hop, the chain failed in audit mode or the call
  came in an unsafe partner session, the influence may be incomplete or empty, and
  the rule passes what it cannot see. A partner must therefore list its public
  writes among the endpoints it refuses in an unsafe session (in the Java SDK,
  `paztport.partner.unsafe-disabled`).
- **A requirement lives in the receiver's own code.** The facts a handler requires
  are named in that service's configuration, beside the handler (in the Spring
  starter, an annotation on it), not in the signed policy. A change to them is a
  deployment of that service. A receiver deployed without its requirement serves
  every request, and nothing outside the service, its callers included, can see from
  the policy what it requires or check that the requirement is there
  ([intent](../poc-sdks/spec/intent.md#how-a-receiver-knows-a-fact-is-required)).
- **A fact's name means one thing across a system.** A fact is accepted at every
  handler that requires its name, so a name the origin states for one purpose is the
  same fact to every receiver that requires it. No signed policy records the names,
  so the deployment keeps them apart.
- **A handler that requires a fact refuses what `audit` would serve.** A request that
  did not verify at the hop, such as one served in `audit` after a failure or with
  Paztport off there, has no facts the handler can believe, so it is refused
  `403 INTENT_MISSING` in every mode
  ([intent](../poc-sdks/spec/intent.md#a-request-that-did-not-verify)).
- **Allowing `intent` comes first.** A verifier that sets `allowedExtensions` refuses
  a block that names `intent` until the set holds it, and the origin's block reaches
  every hop after it. So a deployment adds `intent` to every such set first, and only
  then has origins state facts and receivers require them
  ([intent](../poc-sdks/spec/intent.md#the-origins-part)).

## Limits of the concept

What any design of this kind meets, and what this one has not yet tackled.

**Inherent**

- **Position, not trust.** A compromised hop on a valid route can still misuse that
  route, on each live request that reaches it, and an attacker who can send requests
  through the entry point can trigger as many of those as the entry point lets in
  (see the Java demo's
  [threat model](../poc-demos/java-mesh/README.md#threat-model)).
- **A hop chooses what it sends, except the values a receiver compares with facts the
  origin stated.** A stamp binds the request its signer sends, so a compromised hop
  can make the calls its route allows with any arguments. With the extension
  `intent`, the origin states facts about the request, such as the amount a customer
  was shown, in its own block, which its stamp commits to and every later hop
  forwards unchanged. A handler that requires a fact runs only when a verified origin
  stated it; a handler that compares the fact with its request refuses a value that
  differs ([intent](../poc-sdks/spec/intent.md#the-receivers-part)). Everything else
  is still the hop's: every argument of a call to a handler that requires no fact;
  every field no fact covers; every value a handler does not compare, or compares and
  then relays as the bytes it parsed; and any amount up to a ceiling the origin
  states as a fact.
- **A fact is a constraint, not a budget.** It says what a call may carry, not how
  often the call is made: calls that each match the facts each pass the comparison.
  How often a hop calls a receiver in one request tree is the nonce key's to limit,
  and the nonce cache is per replica (see "Replay state is per replica, and a call
  is made once" above). A service that must hold a request to one charge keeps its
  own record under the request's `rid`.
- **A hop that withholds a call is refused by no one,** and nothing reports it. A
  compromised hop can leave uncalled the receiver that would compare. Finding that
  needs something that knows which calls a request should have made ("Detecting
  misuse on allowed routes", in [where this could go](directions.md)).
- **Intent is as good as the comparison.** The `intent` checks keep a handler that
  requires a fact from running without it, and hand the handler the facts. Comparing
  them with the request, for every field that matters, is the receiving
  application's, and so is acting on the values it compared: a handler that compares
  what it parsed and then relays the bytes has checked nothing for whoever parses
  them next ([the receiver's part](../poc-sdks/spec/intent.md#the-receivers-part)).
- **The origin signs for the user.** The facts are the entry point's statement of
  what the user asked for, not the user's own. A compromised origin states whatever
  facts it likes, as it can already start any route an entry point may, and so can
  any other origin whose routes reach the same receiver. Signing in the user's own
  client would move that trust, and is a direction, not built.
- **A hop chooses the influence it forwards.** Each call's stamp commits to that
  call's influence, so no entry is dropped on the way, but the hop that signs
  decides what it forwards: a compromised hop can leave out a `third-party` entry it
  received, and the receiver applies the owner-aware rule to what is left. The spec
  requires an honest hop to keep every entry; nothing yet lets a receiver check that
  it did ([where this could go](directions.md)).
- **A service is whoever holds its keys.** Those are its stamping key and the TLS
  key the peer check reads, and a pod that can read or mount them is that service:
  its stamps verify. Paztport attests the path, not that each hop is a legitimate
  deployment. That proof belongs to the workload-identity layer: attestation that
  issues identities only to approved workloads (SPIFFE/SPIRE, for one), signed
  images checked at admission, and admission rules on who may run a service's pods.
  Because the peer check binds each stamp to its TLS peer, once TLS identity is
  attested a copy holding a stolen stamping key is refused at the next hop with a
  peer; offline verification has no peer to check.
- **Influence is only as complete as the instrumented path.** Content that reaches a
  component outside an attested hop (a cache, a side channel, training data, a
  person pasting text) is invisible to the rule.
- **The rule counts presence, not effect.** It can't tell whether third-party text
  actually changed what a model did, so it refuses conservatively, preferring a
  false refusal to a missed one; the agents eval
  [measures what that costs](../poc-demos/agents-mcp/eval/README.md#the-support-email-scenario)
  an honest task when the data has no owners. It doesn't refuse on third-party
  text alone: it refuses when untrusted content and private data not owned by the
  destination are both in the influence. Untrusted content can still steer a
  customer's own data to that customer.
- **The proof hides the policy, not the request's route.** The stamps name the
  route to whoever verifies them, and a route's proof is the same on every
  request, so a partner can count and cluster requests by route. It sees one
  route, `<egress>/<partner entry>`, never the internal one. Hiding a request's
  own route from its verifier is not what the proof is for.
- **A binding binds the value read, not its text.** Paztport's own objects are
  read from their bytes, but a tool's arguments and result are the transport's
  content: its JSON parser reads them, and they are hashed as RFC 8785 JCS, which
  treats every number as the 64-bit float that parser reads. So
  `9007199254740993` and `9007199254740992` share one binding, though a tool that
  reads integers exactly sees two (see
  [Hashed content](../poc-sdks/spec/wire.md#hashed-content)).
- **What a partner must learn.** To apply the owner-aware rule, a partner must
  learn each influence entry's class and owner, and match those against the
  destination's owner, which it takes from its own records. Those owners are
  private to the sender. The sources behind each class and owner cross only as
  blinded commitments that the sender can open.

**Not yet tackled**

- **A wire version is adopted by every hop at once.** A verifier takes stamps of
  one version: one on version 5 refuses a version 4 stamp, and one on version 4 a
  version 5 stamp, each `CHAIN_MISSING`, so a system cannot move hop by hop. That
  is the code of any chain that does not read, and no SDK logs that the stamp was
  of another version, so a hop left behind shows only as that refusal. Key files,
  pins, keyrings and reply certificates written for version 4 name no suite and do
  not read: every key is made again and every pin replaced, a partner's included
  ([suites](../poc-sdks/spec/wire.md#suites)).
- **Only the route-ending stamp's proof commitment is checked.** A verifier
  compares the `proof` of one stamp, the one whose `rcv` ends the route it judges.
  An earlier stamp's `proof` commits to the proof its signer sent for a shorter
  route, which no later hop receives. So a later hop, or an audit of a recorded
  chain, cannot check it
  ([the proof commitment](../poc-sdks/spec/wire.md#the-proof-commitment)).
- **Partner replies are not attested.** The egress records each reply from the
  partner as `local-untrusted`, and labels its own response the same, so whatever
  relays the reply passes it on as untrusted. A response stamp under the partner's
  keyring, which the egress already holds from the session reply, would attest it;
  that is a spec addition.
- **Every hop after the origin reads every fact.** The origin's block travels
  unchanged to every later hop on every branch of the request tree, and every record
  of the blocks keeps it. So a value that must stay out of evidence, such as a card
  number, cannot be a fact. In the Java mesh the card is not one, so code in `orders`
  that swaps it is served (row 17d of
  [the scenarios](../poc-demos/java-mesh/README.md#running-it)). Keeping a fact from
  the hops that do not need it is a direction.
- **Intent stops at the egress.** The origin's block does not cross the boundary, and
  an egress puts no `intent` item in its boundary block, which a partner that acts on
  `intent` would refuse `INTENT_MISMATCH`, so a partner is handed no facts, and a
  partner handler that requires one refuses every call `INTENT_MISSING`. The last
  comparison is on this side: in the Java mesh, `payment`, the egress, compares the
  charge with the facts and sends the PSP one built from them. The partner relies on
  the egress for the request, as it does today. Only the Java partner receiver makes
  that refusal. The Go one runs no `intent` check and hands a session's verified
  hand-over to the application, so a Go partner that called the `intent` functions on
  it would read an item in the boundary block as the origin's facts. A Go partner that
  acts on `intent` must refuse any item under it in its own code.

## Limits of this proof of concept

Engineering shortcuts of this repository, not of the design.

- **Keys and certificates are files, with no workload attestation.** In the Java
  demo they are files mounted into each service from `out/keys`; in the Envoy
  Gateway demo they are Kubernetes Secrets. Anyone who can read them, or start a
  pod that mounts them, can act as that service (see "A service is whoever holds
  its keys" above).
- **A signing key is key text held in the process.** Each SDK takes a private key
  only as its key text, and signs with it in the process's own memory. The text
  comes from a file, read by the SDK's own loader or by its caller: the starter, a
  tool or a demo. The policy tools take the policy key the same way. None takes a
  handle to a key held in an HSM or a PKCS#11 provider, so a service that stamps,
  and a policy owner that signs, holds the key's bytes. Lifting this takes a signer
  interface that carries its suite: one the SDK asks for the suite's name and the
  public key, and hands the bytes to sign, so the private key need never leave the
  device.
- **Changing the signature suite has not been done.** One suite, `ed25519`, is
  built. The shared vectors pin how a reader treats a key in a suite it does not
  implement, but no second suite has been implemented, and no rollout from one
  suite to another has been run ([where this could go](directions.md)).
- **The responder mounts the Docker socket**, which is host-level control.
  Acceptable for a local demo only; never do this in a real deployment.
- **The responder's keyring is unpinned.** It checks event signatures against
  `keyring.json` as mounted, without verifying the keyring against the policy pin
  or checking its `notAfter`, both of which the mesh services do. Anyone who could
  replace that file could name their own event signer.
- **The nonce cache is in memory, per replica,** and forgets a key once the
  request's origin can no longer be presented: after the run window and the call
  window together (10 s under the Spring starter's defaults, 30 min 5 s where the
  run window is the spec's default). It has no size cap, so a flood within that
  time grows it, and a long run window holds each key longer. A shared, expiring
  store is optional hardening against a compromised caller; duplicate delivery is
  the receiving application's to handle (see "Duplicate delivery is the
  application's" above).
- **The Spring starter's mode switch is guarded by a token alone.** On a service
  that verifies requests, the starter registers `/admin/mode`, which switches the
  verifier between `audit` and `enforce` or turns Paztport off on the hop, only where
  `paztport.admin-token` is set, and answers only a request whose `X-Admin-Token`
  matches it (the demo makes a token for each run, as `PAZTPORT_ADMIN_TOKEN`). The
  starter verifies every path, this one included, unless `paztport.unverified-paths`
  lists it ([unverified paths](../poc-sdks/java/README.md#unverified-paths)); the demo
  lists `/admin` on each service that has the switch. A real deployment keeps
  management on a port of its own, out of its callers' reach, as Boot's
  `management.server.port` does for actuator; the switch is served on the
  application port, so a deployment that cannot keep it from callers sets no token.
- **The Java SDK needs the JDK's own Ed25519 provider.** It takes Ed25519 from
  SunEC by name, so on a JDK without that provider it signs and verifies nothing.
  Another provider may check a different verification equation, and would then
  accept signatures the other SDKs refuse
  ([the `ed25519` suite's rule](../poc-sdks/spec/wire.md#the-ed25519-suite)); the
  repository's `Ed25519ProviderOrderTest` puts another provider first to show that
  the SDK's answers do not change. Letting an operator choose the provider, with
  the SDK refusing to start unless that provider answers the vectors that separate
  the equations, would lift this.
- **Only the Java SDK runs the `intent` checks on a request.** Its HTTP receiver runs
  the item check, the Spring starter the check of a handler's required facts, and the
  Java mesh uses both. The Go SDK has them as functions and replays their vectors,
  but its HTTP receiver does not run them: a Go service calls them from its own code,
  as the requirement to deployment demo's deployer does. A Go origin states facts
  through the SDK's caller.
  The TypeScript SDK does not implement `intent`, and the extension has no MCP form
  ([intent](../poc-sdks/spec/intent.md)).
- **The demo includes a replay harness.** The Java demo's `payment` can retain its
  last request (`/debug/last-request`, only when `MESH_CAPTURE=true`) so the
  demo can replay and mutate a genuinely valid request. The harness lives in the
  demo and reaches requests through the Spring SDK's `ReceivedRequestListener`
  hook. It simulates an on-the-wire capture and isn't part of the attestation
  model.
- **The demo's evidence stores are stand-ins.** The shop's store of what each
  blinded entry sent to the PSP stood for, and the PSP's record of what each call
  carried, are in memory and exist only when `MESH_OPENINGS=true`.
- **The demo's support desk is a stand-in.** The bearer tokens, the seeded orders
  and the mailer's directory are fixtures, and `assistant` is scripted, with no
  model.

