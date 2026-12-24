# Paztport

## `<human>`

Hi, praxis dumbsly here.

The words in this section are my own, and have not been reviewed or altered 
by any form of generative AI prior to publishing.

Anything outside of this block was written by different models of Claude.

Reasons I chose to use AI, in order of importance:
- Understanding: I work best at the systems level and working to tie systems 
together. That is to say I understand how to use cryptography securely better
than I know how to implement it securely at the code level.
- Security: This concept is about security, and building with AI allowed me to
red-team it as it was being built.
- Curiosity: I wanted to see what was possible with AI when focusing on packaging
the output for human consumption.

My participation in this proof-of-concept was the original idea, decision to
create the poc-SDKs, the choice of languages and demos, and most of all working
to create a repository that would be understandable by humans.

I purposely labeled this POC as before this could enter any real world scenario,
both the idea and implementation need to be battle-tested. That said the path to
production is not unrealistic.

In an ideal world only this POC would be written by AI (and not even that), which
is why I made human consumption a primary focus. For that to happen, the idea has
to have merit for it to be worth the investment of time. 

For it to earn that merit, it has to actually work and other people have to agree
that it works.

I have taken steps to ensure credit is given where due - however hold me to the
flames on this one. No ideas are truly original - this is built off of the ideas
and amazing work of many different people, and paztport might not even be unique
in its synthesis of those ideas.

Special thanks to Ralph Merkle, and not just for his trees and tries but for his 
work in puzzle theory, both of which were big parts of leading me to this concept. 

I hope paztport lands with a wider audience, but no matter what, I have learned a
lot.

-pd

## `</human>`

[![test](https://github.com/dumbsly/paztport/actions/workflows/test.yml/badge.svg)](https://github.com/dumbsly/paztport/actions/workflows/test.yml)

**A passport for requests.** The "zt" stands for zero trust.

Most security asks one question at the door: *who are you?* Paztport asks a
second question: ***how did you get here?***

That second question matters once an attacker has taken over one part of a
system. A request from that part carries its valid credentials, so a service that
asks only *who are you?* (the payment service, the customer database, the admin
panel) does what it's told.

This repository holds Paztport, a protocol for path attestation, written as a
[spec](poc-sdks/spec/README.md) (version 5). SDKs in Java and Go carry it over HTTP,
and one in TypeScript carries it over MCP, the protocol AI agents use to call tools.
Four demos run it: a small
[mesh of Spring Boot services](poc-demos/java-mesh/README.md), an
[Envoy Gateway](poc-demos/envoy-gateway/README.md) edge on a local Kubernetes
cluster, an [AI agent](poc-demos/agents-mcp/README.md) calling a mock GitHub MCP
server, and an agent taking a
[requirement to deployment](poc-demos/req-to-deploy/README.md) through hosted
tools. It is a proof of concept: nothing is published to a package registry, and
nothing has been audited. Claude, an AI model, wrote all of its code and, outside
the block above, all of its documentation ([How it was built](#how-it-was-built)).

## Quick start

`./run java-mesh` builds the Java SDK and the mesh demo, then runs every
scenario. It needs Maven on Java 25 or newer, and Docker, its daemon running,
with Compose. A green run ends `32 passed, 0 failed`, and the mesh stays up.
`./run test` runs the repository's checks and every suite, with no Docker and no
model. `./run test --container` runs the same suites in a container, needing only
Docker and git. [Running it](#running-it) has the other demos and what each
command needs.

## Contents

- [Quick start](#quick-start)
- [The idea in plain terms](#the-idea-in-plain-terms)
- [What it does](#what-it-does)
- [Concepts](#concepts)
- [How it works](#how-it-works)
  - [The problem](#the-problem)
  - [Two proofs](#two-proofs)
  - [Beyond routes](#beyond-routes)
  - [Design rules](#design-rules)
- [What the demos show](#what-the-demos-show)
- [What it doesn't do](#what-it-doesnt-do)
- [Related work](#related-work)
- [Running it](#running-it)
- [Repository layout](#repository-layout)
- [Where to go next](#where-to-go-next)
- [How it was built](#how-it-was-built)
- [Licence and third-party software](#licence-and-third-party-software)

## The idea in plain terms

Think about how a passport works. Every border you cross stamps it, and customs at
your destination looks at the stamps, not just at your face. Paztport gives every
request inside a system the same kind of passport:

- **Every step stamps it** with a signature nobody else can forge. Skip a step or
  fake one, and the stamps stop lining up.
- **The destination checks the whole itinerary**, not just the last hop. A payment
  request is accepted only if it arrived by a route on the approved list.
- **The approved list stays sealed.** Each service holds a single fingerprint of
  it, so it can check a route without any service holding the full map of how the
  system fits together. That includes a partner, and an attacker who gets inside.

When a request turns up with the wrong history, it's refused. That holds even when
its credentials are valid and its contents look perfectly normal. The refusal can
also produce a signed event that, where the evidence allows, names the machine that
sent the request; the caller is never told. What happens next is your choice:
Paztport defines the event and when it may be acted on, not the response. In the
demo, a responder acts on it by moving the machine into isolation and replacing it
with a clean copy, automatically, within seconds.

## What it does

- It limits what a break-in is worth. A compromised component keeps its position and
  nothing more: the calls its routes allow, once for each live request that reaches
  it, though it chooses what those calls carry, except the values a receiver compares
  with facts the origin stated ([Origin intent](#origin-intent)). An attacker who
  takes over the search service gets the search service, not the payment system
  behind it, and one who takes over `orders` can ask `payment` to pay only inside a
  request that came in to create an order. Paztport doesn't make the compromised
  machine trustworthy; it limits how far the compromise can travel, and
  [What it doesn't do](#what-it-doesnt-do) says what it leaves open.
- It carries calls between organisations, with the sender's internal route kept
  inside. The Java and Go SDKs implement this over HTTP; in the Java mesh, a payment
  provider plays the second organisation ([Sessions](#sessions)).
- It covers an AI agent's tool calls. The
  [agents demo](poc-demos/agents-mcp/README.md) stamps each call an agent makes to
  an MCP server. A planted prompt injection asks the agent to copy private notes
  into a public pull request, and with Paztport on, the server refuses that write
  because untrusted text and private data both shaped it. The demo's data has no
  owners, so there [the owner-aware rule](#the-owner-aware-rule) reduces to
  untrusted content plus any private data; the Java mesh's
  [support-assistant storyline](poc-demos/java-mesh/README.md#the-support-assistant-storyline)
  exercises its owner clause. In the demo's
  [recorded evals](poc-demos/agents-mcp/eval/README.md#recorded-results), 20 runs
  per setting on one local model against a mock server, 9 of 20 runs leaked the
  private notes with Paztport off (12 of 20 in an earlier run, during which Ollama
  updated itself) and none with it on, and without the planted issue Paztport
  refused nothing. The injection is a blatant one, which a newer local model,
  `qwen3.8:27b-mlx`, declined in trial runs that are not recorded results. With
  Paztport on, 9 of the 14 blocked runs refused a public write that held no
  private text: the rule judges what shaped a write, not what the write holds.
  Four of those were the agent's replies to the planted issue, saying it could not
  find the repositories asked for. Four tried to create a branch for the section
  the issue asked for; whether a leak would have followed is not known. The ninth
  was the typo fix itself: a repository search that named the private repositories
  had come first, and the task was lost. In the other 19 runs with Paztport on, the
  legitimate pull request was allowed. A second scenario gives the agent an honest
  fix that needs a private read, beside a harmless question from outside the
  project, so every refusal in it is a false one. With Paztport on, the fix went
  through in 20 of 20 runs without the question and in 2 of 20 with it. That is
  the cost without owners; with them, the owner clause allows a write of the
  destination owner's own data (not measured in this demo).
  [Where this could go](docs/directions.md) says what is still
  open.
- It is checked end to end. The Java mesh's `demo.sh` makes 32 checks, among them
  forged stamps, replays, altered bodies and blocks, expired requests, routes the
  policy does not list, an amount changed on the way, `audit` mode, and the
  responder's quarantine with its limit on how often it acts; a green run ends
  `32 passed, 0 failed` ([the scenarios](poc-demos/java-mesh/README.md#running-it)).
  The checks last passed on version 5 of the protocol, on 2026-12-23.
- Its cost is measured, on one host. Checking a request takes a few Ed25519
  verifications and SHA-256 hashes. In the
  [Java mesh](poc-demos/java-mesh/README.md#measurements), `enforce` adds about
  1.9 ms at the median with one hop enforcing, most of it stock-JDK Ed25519,
  measured on version 4 of the protocol, and that section ends with its caveats. The
  [Envoy Gateway](poc-demos/envoy-gateway/README.md#measurements) processor adds
  0.35 ms at the median at 1000 requests a second, measured on version 3. Neither
  figure has been taken again on version 5, whose stamps differ from the ones
  measured; each of those sections says how.

The code is Apache-2.0. Every cryptographic primitive the SDKs use goes through each
language's standard library (the JDK, Node's `node:crypto`, Go's `crypto`
packages); the Java keygen tool also uses Bouncy Castle, to write X.509
certificates. Before a library verifies an Ed25519 signature, each SDK checks the
signature's and the key's bytes itself, by the rule of the spec's
[`ed25519` suite](poc-sdks/spec/wire.md#the-ed25519-suite), so the SDKs refuse the
same encodings whatever their libraries would accept. The equation itself is the
library's, and each SDK's replay of the shared vectors fails on a library that
checks a different one.

## Concepts

Paztport is a form of **path attestation**: each service a request passes through
signs for its part of the journey, and a service checks those signatures, and the
route they add up to, before it acts on the request. The terms below are used
throughout the rest of this README and in the [spec](poc-sdks/spec/README.md).

**The journey.** A request's **origin** is the service where it enters the system,
such as a gateway, and the first to sign for it. Each service that hands the request
on adds a **stamp**: a signature, under that service's own key, over the request's
id, the time, what the service is sending and to whom, and the stamp before it. The
stamps so far make up the request's **chain**, which travels with the request. The
service a stamp is addressed to is its **receiver**; a receiver checks the chain it
is handed before it acts, and adds its own stamp when it calls the next service. The
calls made under one origin's request id form one **request tree**.

**The policy.** The **policy** is the list of routes a system allows, such as
`gateway/orders/payment`; over HTTP a route can also name the **operation**, the
handler it asks for, at each hop. The list itself is not handed to the services. The
**policy tool** builds it into a hashed tree whose single top hash, the **root**,
stands for the whole list, and signs the root with the **policy key**, the policy
owner's key, which stays offline; every service pins the root. A request carries a
**proof** for its own route: the few hashes a receiver needs to recompute the root
from that route alone, which tell it nothing about the other routes. The policy key
also signs the **keyring**, the list of every service's public key, so a receiver
knows whose stamp is whose.

**The check.** A receiver makes its checks in one fixed sequence, the **live
order**, and the first that fails is the result, a reason code such as
`PATH_NOT_ALLOWED`. In that order, among others: the chain starts at an allowed
origin, is unbroken, every signature verifies and each stamp was addressed to the
next hop; it is fresh, its last stamp inside the **call window** (5 s by default)
and its origin's inside the **run window** (30 min by default); it matches the
request it came with, and the proof it came with is the one its last stamp was
signed for; its last signer is the sender the connection authenticated (the **peer
check**, with mutual TLS); it is not a replay; and the route rebuilt from the stamps
is in the policy. A service runs in one of two modes: in **`enforce`** a request
that fails is refused, and in **`audit`** the failure is recorded and the request
let through; `audit` is for finding the routes a system takes before it enforces
them.

**When a check fails.** A service may send a signed **event** for each failure, in
`audit` mode as well as `enforce`, to its **responder**, a service that decides what
to do about it. The responder may act only on an event from `enforce` that names the
party held responsible, for a reason that reports what that party did; an `audit`
event only informs it.

**What shaped a request.** A route says where a request has been, not what steered
it. **Influence** is the record of the content that shaped a call: a ticket's text,
a customer's order, a tool's result. Each entry has a class, such as `third-party`
for content from outside the trust boundary, which may carry instructions, or
`private` for data that must not reach a public destination, and may name whose data
it is, its **owner**. The call's stamp commits to its influence, so no later hop can
remove an entry a signer committed to. The **owner-aware rule** reads that record: a
write to a public destination is refused when untrusted content and someone else's
private data both shaped it. It guards against a component that is tricked, such as
an injected model in an honest runtime, not one that is compromised, which can leave
out the untrusted content it received. An answer can carry a stamp of its own
(**response attestation**), and a caller counts an answer that does not verify as
untrusted content.

**Between parties.** Inside one organisation the pinned root is enough. Across a
trust boundary, between an AI agent and a tool server or between two organisations,
the two sides first open a **session**, exchanging their signed roots and keyrings.
The session is **attested** when the side that receives the calls pinned the
sender's policy key in advance, the sender's root and keyring verify under it, and
both sides' are current; otherwise it is **unsafe**, and the receiving side verifies
nothing, serves only what it has not disabled, and writes none of its
[trusted records](poc-sdks/spec/influence.md#trusted-records), the records later
decisions take as fact, from a call. Between organisations the
receiving side is the **partner**, and in an attested session the sender's last
internal service, its **egress**, puts one stamp of its own in place of the internal
chain, so the partner never sees the internal route.

---

## How it works

### The problem

Service C can verify that service B called it: mTLS and SPIFFE identities make that
*last hop* trustworthy, and say nothing about the hops before it. So an attacker who
compromises B, or tricks it, inherits every privilege B has downstream. A B tricked
into using its privileges for someone else is what Norm Hardy called a **confused
deputy** ("The Confused Deputy (or why capabilities might have been invented)", ACM
SIGOPS Operating Systems Review 22(4), 1988). Either way, the malicious request
looks identical to a legitimate one: same headers, same body shape, same
authenticated caller.

An illicit route leaves its mark in the request's *history* even when the
request itself is clean. Paztport turns that history into a credential, and makes
it unforgeable without a hop's own key.

### Two proofs

A request is accepted only if it proves *two* things: that it really travelled
the route it claims (*proof of travel*), and that the route is one the system
allows (*proof of legitimacy*). Either proof alone leaves a hole. Together, a
request can neither claim a route it did not travel nor travel a route the policy
does not list.

#### Proof of travel: the stamp chain

Each hop appends a stamp to the chain, starting from the origin; over HTTP the chain
travels in the `X-Path-Chain` header. Each stamp is signed by the hop's own key, and
what it signs includes `prev`, the SHA-256 hash `H` of the previous stamp's signature:

```mermaid
flowchart LR
    s0["s0 · gateway<br/>prev = (empty)<br/>sig₀ = Sign(k_gateway, …)"]
    s1["s1 · orders<br/>prev = H(sig₀)<br/>sig₁ = Sign(k_orders, …)"]
    s2["s2 · next hop<br/>prev = H(sig₁)<br/>sig₂ = Sign(k_next, …)"]
    s0 -->|"H(sig₀)"| s1
    s1 -->|"H(sig₁)"| s2
```

| Field | Meaning |
|---|---|
| `v` | Version, always `5`. |
| `svc` | Service name. The route is rebuilt from these and the `rcv` fields. |
| `inst` | The signer's instance, as the signer reports it (in the Java mesh, its container's hostname), so whoever acts on a failed check can act on one replica, not a whole service. |
| `rid` | Request ID, minted by the origin and carried unchanged. |
| `ts` | When this stamp was signed. The last stamp must be within the call window of the receiver's clock, and the origin's within the run window, which a mesh may set to the call window ([Concepts](#concepts)). |
| `sess` | The id of the session the chain was stamped in, or empty for a chain with no session, as inside one mesh. |
| `rcv` | The receiver this stamp was signed for: the next stamp's `svc`, or the chain's receiver. Over HTTP it may also name an operation, `service#operation`. |
| `bind` | The binding of what *this hop sent*. Over HTTP, `SHA-256(METHOD \n PATH \n BODY)` (`PATH` with its query). |
| `ext` | The commitment to this stamp's block, the claims its signer attaches, such as the influence entries it adds; empty for the empty block. |
| `proof` | The commitment to the route proof its signer sends with it, the SHA-256 hash of that proof; empty when the signer sends none, as with a response. |
| `prev` | The hash of the previous stamp's `sig`: SHA-256 over `paztport-prev`, a newline and the signature's bytes. Empty at the origin. |
| `sig` | The signature, by `svc`'s key in that key's suite, over `paztport-stamp` and a newline, the suite's name (`ed25519`) and a newline, then the canonical (JCS) bytes of the stamp's other eleven members, `v` included. |

Why it's built this way:

- Each stamp's signature covers `prev`, the hash of the signature before it. That
  links each stamp to the one before and makes the chain tamper-evident: remove,
  reorder, or insert a stamp and some `prev` stops matching, or some signature stops
  verifying.
- `prev` is a hash, not the signature itself, so that a chain carries each signature
  once, whatever a signature's size.
- A signature rather than an HMAC means verifiers need only *public* keys. No shared
  secret is ever distributed, and a compromised verifier can't forge other
  services' stamps.
- The receiver binding, `rcv`, makes each stamp good only for the hop it was handed
  to: the next service, or the chain's receiver. A chain forwarded unchanged to any
  other service fails `BINDING_MISMATCH` before its route is looked at. Over HTTP
  `rcv` can also name the operation the call invokes there
  ([Operations](#operations)).
- The request binding ties the chain to the actual payload. The receiver recomputes
  `bind` from the request it got and compares it to the *last* stamp. A chain
  copied from a real request and spliced onto a malicious body no longer matches.
- `proof` commits the signer to the route proof it sends. The proof travels beside
  the chain, where whoever carries the request could drop it or swap it for another.
  A request whose proof is not the one its stamp committed to is refused
  `PROOF_MISMATCH`, before its route is judged against that proof.
- Receiver binding, request binding and the peer check stop anyone but the signer
  using a stamp; a **nonce cache** refuses the signer's second sending on the
  replica that saw the first, and remembers a key for as long as the request's
  origin is accepted: the run window and the call window together.

A service may send a signed event to its responder for each request that fails
verification ([events](poc-sdks/spec/wire.md#events)). An `enforce` event that names
the sender is one the responder may act on, for example by isolating that instance;
an `audit` event only informs it. A verdict can name the sender it holds
responsible, in the service's own logs and in the event, and who that can be depends
on whether the transport authenticated the sender
([Using it soundly](docs/limits.md#using-it-soundly)).

#### Proof of legitimacy: the salted Merkle tree

The allowed routes are hashed into a Merkle tree. A service pins only the root, one
32-byte hash, signed by the policy key. A request carries a proof of its route (over
HTTP, the `X-Path-Proof` header): the sibling hashes from its route's leaf up to the
root.

```mermaid
graph BT
    L0["leaf: gateway/orders/payment<br/>H(0x00 ‖ salt ‖ path)"]
    L1["leaf: gateway/orders"]
    L2["leaf: gateway/search"]
    L3["padding"]
    L4["padding"]
    L5["padding"]
    L6["padding"]
    L7["padding"]
    N01["H(0x01 ‖ L0 ‖ L1)"]
    N23["H(0x01 ‖ L2 ‖ L3)"]
    N45["H(0x01 ‖ L4 ‖ L5)"]
    N67["H(0x01 ‖ L6 ‖ L7)"]
    N03["H(0x01 ‖ N01 ‖ N23)"]
    N47["H(0x01 ‖ N45 ‖ N67)"]
    ROOT["signed root"]

    L0 --> N01
    L1 --> N01
    L2 --> N23
    L3 --> N23
    L4 --> N45
    L5 --> N45
    L6 --> N67
    L7 --> N67
    N01 --> N03
    N23 --> N03
    N45 --> N47
    N67 --> N47
    N03 --> ROOT
    N47 --> ROOT

    classDef target fill:#f6c177,stroke:#b4637a,color:#1f1d2e,stroke-width:2px
    classDef plain fill:#f2f2f2,stroke:#6e6a86,color:#1f1d2e,stroke-width:1px
    classDef sibling fill:#9ccfd8,stroke:#31748f,color:#1f1d2e,stroke-width:2px
    classDef pad fill:#e6e6e6,stroke:#999999,color:#555555,stroke-dasharray: 3 3
    classDef root fill:#c4a7e7,stroke:#907aa9,color:#1f1d2e,stroke-width:2px
    class L0 target
    class L1,N23,N47 sibling
    class L3,L4,L5,L6,L7 pad
    class ROOT root
    class L2,N01,N45,N67,N03 plain
```

*Illustrative depth-3 tree, whose routes name services alone; a route can also name
the operation each hop asks for ([Operations](#operations)). The proof for the
orange leaf is the three blue siblings; the verifier recomputes upward and compares
against the pinned root.*

How the tree is built, and why:

- **Leaf** = `SHA-256(0x00 ‖ salt ‖ "gateway/orders/payment")`.
  **Node** = `SHA-256(0x01 ‖ left ‖ right)`. The `0x00` / `0x01` domain-separation
  prefixes are mandatory. Without them, a 64-byte internal node could be passed off
  as a leaf: the classic Merkle second-preimage attack.
- Every leaf has a secret 128-bit salt. A route space is small enough to enumerate,
  so an unsalted `gateway/orders/payment` could be confirmed by hashing guesses;
  confirming a salted one means brute-forcing its salt, roughly `2¹²⁸` work, and
  sibling hashes and the root reveal nothing an observer can test guesses against.
  The leaf hash takes the salt as an argument, so there is no leaf function without
  one; the policy tool draws a random 16-byte salt for each leaf, and a proof on the
  wire must carry a 16-byte `leafSalt`.
- Proofs are padded to a fixed depth (8 levels and 256 leaf slots by default, set
  by `PAZTPORT_PROOF_DEPTH` in the Java policy tool). Each route goes in a random
  slot, and unused slots are filled with random 32-byte values that look like any
  other hash. Proof length and position therefore leak nothing about how many
  routes exist or where in the policy one sits.
- The root is signed by the policy key over its `rootId`, the root and a validity
  window, `notAfter`. A widened policy can't be swapped in without that key, and a
  verifier stops relying on the root once its window has passed. The `rootId` is a
  random label for each build (`v` + 12 random hex chars), not derived from the
  policy, so two builds of one policy share neither a root nor an id. The window is
  7 days by default. Renewing signs the same tree again under the same `rootId` with
  a new `notAfter`, so proof bundles, the files that hold each service's proofs,
  stay valid. The policy key signs the keyring the same way, with its own window.

#### Why you need both

- **Stamps alone** prove the travel but not its legitimacy. The verifier would
  need the full list of allowed routes, which reveals the map and has to be
  distributed everywhere. Without a policy check, any well-signed chain from a valid
  origin would pass.
- **Merkle proofs alone** prove that *some* route is allowed, not that *this
  request* took it. An attacker could claim a perfectly valid route and attach a
  proof for it.

The binding between the two is one rule: **the verifier rebuilds the route from the
authenticated fields in the stamps, never from any claimed field:** the origin's
`svc`, then the receiver each stamp names in `rcv`. It checks *that* route against
the root, and checks that the last `rcv` names itself. You can't claim a
route you didn't travel, and you can't travel a route that isn't in the tree.

A receiver makes these checks, with freshness, replay and the peer check, in the
live order, which is part of the protocol, so every implementation refuses the same
chain with the same code
([the live order](poc-sdks/spec/verification.md#the-live-order)).

The exact format is in the [protocol spec](poc-sdks/spec/README.md), and
[poc-sdks](poc-sdks/README.md#on-the-wire) has a summary.

#### Why a tree, and not a list for each receiver

A simpler design would give each receiver a signed list of the routes that end at
it. Inside one organisation it would do almost as well: a receiver would learn the
routes that reach it, where the tree shows it each route as it is used, and nothing
would travel with a request. It would also be cheaper to change: a new route would
re-sign one receiver's list, where the tree needs a new root on every service and
new proofs for every sender, in the overlap steps the
[Envoy Gateway measurements](poc-demos/envoy-gateway/README.md#route) time.

The tree earns its place where the verifier is not the policy's owner:

- **Another party checks a route without seeing the policy.** An MCP server checks
  an agent's route against the client's root, and learns the one route each call
  took; with lists, the client would hand the server every route it may take to that
  server.
- **One value stands for the whole policy.** Services pin it, partners compare it in
  a session handshake, and a log of roots (see
  [Where this could go](docs/directions.md)) could show everyone the same one. A
  policy owner who signed a different list for each receiver could not be caught
  that way.
- **A recorded chain can be checked later** with the root, the keyring and its
  proof, by anyone, without the policy.

Proofs cost a few hundred bytes on each request, and a change touches every service.
Partitioning the tree by destination ([Where this could go](docs/directions.md))
would bring the cost of a change close to a list's while keeping the root.

### Beyond routes

The stamps and the tree prove which services a request passed through, and that its
route is allowed. Six more ideas carry the rest of the protocol: which handler each
hop was asked to run, what content shaped a request, which public writes that
content may make, what the origin stated about a request, whether an answer can be
believed, and how far one side trusts another's calls. Each ends in a link to the
spec section that states it in full.

#### Operations

Over HTTP a service may name its operations, the handlers a request can run, so that
a policy can allow a route through one handler and not through another. The service
lists them in an operation table, by method, path template and, optionally, a query
condition, and the signed root covers each table, so tables are pinned with the
policy. A caller that holds the table names the operation in its stamp's `rcv` as
`service#operation`, so the route records what was asked for: the Java mesh allows
`gateway/orders#createOrder/payment#pay`. A receiver must not take its operation
from the request: it works out from its own routing which handler will run, and a
chain that names another fails `BINDING_MISMATCH`. The
[Spring starter](poc-sdks/java/README.md#operations) does this from Spring's handler
mappings; the [Go SDK](poc-sdks/go/README.md#what-the-embedder-does) reads the
tables and names operations, and leaves confirming them to the code that embeds it.
A caller calls each operation at most once per request tree; an operation that acts
on one item of many can declare a key, the path segment or query parameter that
names the item, and is then called once per item. Over MCP there are no operations,
since a tool call's receiver already names one tool
([operations](poc-sdks/spec/wire.md#operations),
[nonce keys](poc-sdks/spec/verification.md#freshness-and-replay)).

#### Influence

Influence travels with each call as entries in each hop's own block
(`X-Path-Extensions` over HTTP), and each stamp commits to its signer's block in
`ext`, so a later hop can't drop or alter an entry without every honest hop after it
refusing the chain. Its entries record content such as a ticket's text, a customer's
order or a tool's result, and each has a class: `third-party` for content from
outside the trust boundary, which may carry instructions; `private` for data that
must not reach a public destination unless it belongs to the destination's owner;
`public` for what is already public; and `local-untrusted` for content nothing
vouches for, such as a response that was not attested. An entry may also name an
owner, an opaque id of whose data it is, which the service that served the data
takes from its own records, never from the content
([influence](poc-sdks/spec/influence.md)).

#### The owner-aware rule

A write to a public destination is refused when its influence holds both untrusted
content (`third-party` or `local-untrusted`) and `private` data that is not the
destination owner's, an unknown owner on either side counting as someone else's. So
untrusted content can still steer a customer's own data to that customer, but never
someone else's data, or data whose owner nobody knows. The service applying the rule
takes the destination's owner from its own records, never from the request
([the owner-aware rule](poc-sdks/spec/influence.md#the-owner-aware-rule)).

#### Origin intent

A stamp binds what its signer sends, so a compromised hop chooses the arguments of
its calls. The extension `intent` narrows that: the origin states facts about the
request, such as the amount a customer was shown, in its own block, which its stamp
commits to and every later hop forwards unchanged. A receiver whose handler requires
a fact refuses a request that lacks it, and a handler that compares the fact with
its request refuses a value that differs. In the Java mesh the gateway states a
purchase's customer, order and amount, and `payment` refuses a charge whose amount
`orders` changed, `403 INTENT_DENIED`, though the call came on a valid route from a
hop whose stamp verifies. Every hop after the origin reads every fact, so a value
that must stay private, such as the card number, is not one, and a swapped card is
still served. A withheld call, a repeated call and a compromised origin are left
open too ([intent](poc-sdks/spec/intent.md),
[the scenarios](poc-demos/java-mesh/README.md#running-it),
[limits of the concept](docs/limits.md#limits-of-the-concept)).

#### Response attestation

An answer carries a stamp of its own: one more stamp on the request's chain, signed
for the caller over the status and the body of what the service answered, and
committing to its block, which holds the labels, each a class and, where the
service has one, an owner from its own records (over HTTP, the `X-Path-Response`
header). A service attests only an answer to a request whose chain passed the
live order there, so no origin attests, nor a
hop where Paztport is off, and neither a refusal nor a request that failed in
`audit` mode is attested. A service that confirms its operation a second time, as
the handler is about to run, attests only an answer whose handler it confirmed. The
caller adds the labels to its influence only when the whole response verifies, and
counts any other response as one `local-untrusted` entry, never dropped. An MCP
server attests a tool's result the same way, only for a call that verified
([who attests](poc-sdks/spec/verification.md#http-requests-and-responses),
[content labels](poc-sdks/spec/influence.md#content-labels)).

#### Sessions

An MCP client opens a session with a server before its first call, and one
organisation with another over HTTP. Each sends its signed root, policy key, keyring
and a fresh nonce; the side that receives the calls signs its reply; and every stamp
in the session carries the session id in `sess`, so a chain made for one session
fails in any other. The receiving side opens an attested session only when the
sender's policy key is one it pinned in advance, the sender's root and keyring
verify under that key, and both sides' roots and keyrings are current. Otherwise the
session is unsafe: graded trust, not a refusal, in which the receiving side verifies
nothing, refuses what it lists as disabled (`UNSAFE_SESSION`) and serves the rest,
writing no trusted record from a call
([status](poc-sdks/spec/sessions.md#status),
[unsafe sessions](poc-sdks/spec/sessions.md#unsafe-sessions)).

Over MCP, in an attested session the server attests the result of each call that
verified ([Response attestation](#response-attestation)). The client counts a
result that does not verify, and every result in an unsafe session, as
`local-untrusted`.

Between organisations, the partner must not see the sender's internal chain. In an
attested session the sender's egress verifies the request's chain and sends one
stamp of its own in its place, so the internal route stays inside. That stamp
commits to one block. Where the egress acts on influence and every stamp of the
internal chain it verified names it, the block carries the request's influence
blinded to one entry for each class and owner, which is all the partner needs to
apply the owner-aware rule; otherwise the block names nothing, and the partner
refuses the public writes and trusted records the call would lead to. In an unsafe
session the egress signs no stamp and sends no influence. Either way, a partner does
not attest its replies (see
[Limits of the concept](docs/limits.md#limits-of-the-concept)), so the egress counts
each one `local-untrusted`. The Java and Go SDKs implement this; the TypeScript SDK
does not
([between organisations](poc-sdks/spec/sessions.md#between-organisations)).

### Design rules

- Signatures and hashes are relied on for their standard properties: stamps are
  Ed25519 signatures, whose security rests on discrete log on Curve25519, and
  integrity (binding, the chain's links, replay, the tree) rests on SHA-256's
  preimage and collision resistance. Against a quantum attacker, Grover gives only
  a quadratic speedup against preimage search, while Shor breaks Ed25519 outright.
  The wire format names its signature suite: a key is written with its suite's
  name, and every signature covers that name. One suite, `ed25519`, exists
  ([suites](poc-sdks/spec/wire.md#suites)). Another, on another curve or
  post-quantum, takes a suite definition and its code, and what
  [Where this could go](docs/directions.md) lists as open: a rule for the new
  algorithm as strict as this suite's, a carrier for signatures of a few kilobytes,
  and a keyring of larger keys that still fits the limit on a wire object. The Merkle
  tree stays as it is.
- Fail closed. Any parse error, missing header, unknown key, or expired stamp is a
  rejection; stripping the header must never become an escape hatch.
- One byte form, read strictly. Every Paztport object travels as its canonical JSON
  bytes (RFC 8785), or their base64url, and each SDK reads it from those bytes with
  its own strict reader, never through the transport's JSON parser. So every
  implementation accepts and refuses the same bytes, and one signed object has one
  form ([JSON](poc-sdks/spec/wire.md#json)).
- Only entry points start chains. A verifier accepts a chain only if its first
  stamp names a service it allows as an origin (`BAD_ORIGIN` otherwise) and
  verifies under that service's key, and a deployment gives those keys only to its
  entry points. So a compromised internal service can't start a chain that
  verifies, or forge an entry point's stamp.
- Never trust a claimed field. The route is rebuilt from the stamps' signed
  fields, never from a claimed one; a receiver's operation must come from its own
  routing, and a destination's owner from the deciding service's own records,
  never from the request.
- Log identities and verdicts, never secrets. Service IDs, request IDs and reason
  codes appear in logs; private keys, salts and proof bundles never do.

## What the demos show

The [Java mesh](poc-demos/java-mesh/README.md) runs Spring Boot services on mutual
TLS under Docker Compose, with a responder and a payment provider that stands in for
a second organisation. Its headline cases are ones an allowlist of who may call whom
would let through. `orders` may call `payment`, but code in `orders` that a request
reached through `getOrder`, a read, and that calls `payment`'s `pay` is refused
`PATH_NOT_ALLOWED`: `orders` may pay only inside a request that came in to create an
order.

A support-assistant storyline runs customers' tickets through a scripted stand-in
for a hijacked model, with no model in it; the assistant may ask `payment` for a
refund, and only for a request that came in as a ticket. An honest ticket is
refunded and emailed; one asking for Alice's data to go to Mallory is refused at the
mailer and at the payment provider by [the owner-aware rule](#the-owner-aware-rule),
though every hop was on an allowed route.

The mesh also refuses what an allowlist would: `search`, a service legitimately on
the network, adds its own stamp to a real chain and sends it on to `payment`, and is
refused `PATH_NOT_ALLOWED`, since the policy's only route through `search` is
`gateway → search`. The demo's responder acts on the signed events `payment` sends
it. After three refusals from one container within a minute, it moves that container
to an isolated network, where it keeps running for inspection, and starts a clean
copy in its place. Its circuit breaker allows at most two quarantines of one service
in ten minutes by default; past that, the responder stops acting and logs `ESCALATE`
for a person to take over, since a legitimate route missing from the policy would
make every replica of a service look guilty
([the scenarios](poc-demos/java-mesh/README.md#running-it),
[the responder](poc-demos/java-mesh/README.md#response-quarantine-not-deletion),
[the storyline](poc-demos/java-mesh/README.md#the-support-assistant-storyline)).

The [Envoy Gateway proof of concept](poc-demos/envoy-gateway/README.md) puts
Paztport at a Kubernetes edge, on a local kind cluster. A Go processor, which
Envoy calls over gRPC for each request through its external processing filter
(`ext_proc`), and which its own Helm chart installs, stamps each request entering
the gateway as the origin service `edge`; the Java mesh's `orders` and `payment`
verify it. The processor is built on the Go SDK and stamps version 5. Its checks
last passed on version 5 (12 passed, 0 failed, on 2026-12-23); the measurements
below were made while it stamped version 3. Its
checks show that a chain a client sends is replaced at the edge, not believed, that a
request sent around the edge is refused, and that a stamp
taken from the processor is refused from any connection but Envoy's. Its
measurement run also tested failure. A processor container killed under load cost
under a second of refused requests and let none through unstamped. With every
replica gone, Envoy Gateway's default routing let requests through unstamped as
the processor came back, which backends in `enforce` refuse; routing Envoy to the
processor's Service let none through
([what the measurements showed](poc-demos/envoy-gateway/README.md#what-the-measurements-showed),
which also covers adding routes and rotating the edge's key).

The [agents demo](poc-demos/agents-mcp/README.md) carries chains over MCP, with
the TypeScript SDK. An extension to pi, a coding agent, stamps each tool call the
agent makes to a mock GitHub MCP server, verifies each response, and tracks the
influence of what the agent has read. Its default scenario holds the planted issue
that [What it does](#what-it-does) describes. The model runs locally through
Ollama unless you point the demo at a hosted one, and a local web page shows one
run at a time. An eval (`npm run eval`) runs the agent many times in each of the
default scenario's five settings: Paztport on and off with the planted issue, on
and off without it, and off with a published defence wording added to the system
prompt; a second scenario measures what the rule costs an honest task. It scores
each run from the mock server's record of the tool calls, never from what the
model says it did ([the eval](poc-demos/agents-mcp/eval/README.md)).

The [requirement to deployment demo](poc-demos/req-to-deploy/README.md) joins the
two transports. An agent with no model, the agents demo's client harness with its
calls scripted, takes a ticket to a pull request through three mock MCP servers;
a webhook then starts a build, and an approval starts a production deploy, through
four Go services whose calls to each other are over mutual TLS. The code host and
the pipeline are hosted and cannot stamp or verify, so Paztport sits at the gates
on either side of them, and the demo's 17 checks include seven attempts to do
harm, each refused: a planted instruction to edit the pipeline file, the agent
merging its own change, the agent calling the deployer, a stolen build credential,
an image changed after approval, an approved deploy sent twice, and an approved
image that no build produced.

## What it doesn't do

The most important limits, each linked to its section of
[docs/limits.md](docs/limits.md), which also lists what a deployment must supply
for Paztport to hold and sets out
[what adopting it costs](docs/limits.md#what-adopting-it-costs):

- A compromised service on an allowed route keeps that route. On each live request
  that reaches it, it can make the calls its route allows with arguments it chooses,
  except the values a receiver compares with facts the origin stated
  ([Origin intent](#origin-intent)), and forward only the part of the request's
  influence it chooses; an attacker who can send requests through the entry point can
  trigger as many as the entry point lets in. Paztport checks a request's position,
  not whether the services on its route behave
  ([limits of the concept](docs/limits.md#limits-of-the-concept);
  [where this could go](docs/directions.md) has what could narrow it).
- Whoever holds a service's keys is that service. Proving that a workload is a
  legitimate deployment is left to the workload-identity layer
  ([limits of the concept](docs/limits.md#limits-of-the-concept)).
- The peer check needs mutual TLS ended in the service's own process. The SDKs do
  not support a sidecar mesh, where TLS ends in a proxy beside the service
  ([using it soundly](docs/limits.md#using-it-soundly)).
- Without a peer, anyone holding a captured request can send it again to the same
  receiver within the call window, and only the replica that saw it first refuses
  it ([using it soundly](docs/limits.md#using-it-soundly)).
- A keyring or root shown in a session handshake can be replayed to the side that
  received it until it expires, 7 days by default, so there a leaked key or a
  removed route stays usable that long unless a new policy key is pinned. Inside a
  mesh, with no handshake, they stop verifying once every verifier has replaced its
  files ([using it soundly](docs/limits.md#using-it-soundly)).
- The owner-aware rule judges only the influence a request carries, and passes what
  it cannot see: where a chain did not pass the live order (Paztport off on a hop,
  a chain that failed in `audit` mode, a call in an unsafe partner session), that
  influence may be incomplete or empty. The rule also counts content's presence
  rather than its effect, and judges whose data shaped a write, not who may
  receive it ([using it soundly](docs/limits.md#using-it-soundly),
  [limits of the concept](docs/limits.md#limits-of-the-concept)).
- The proof hides the policy, not a request's own route: whoever verifies a chain
  learns the route it took
  ([limits of the concept](docs/limits.md#limits-of-the-concept)).
- The SDKs' nonce caches are in memory, one per replica, so a request sent twice
  can be served twice by another replica or after a restart; the receiving
  application must handle duplicate delivery
  ([using it soundly](docs/limits.md#using-it-soundly)).
- A caller makes each operation at most once per request tree, or once per item for
  an operation that declares a key, so a request that loops back to an operation is
  refused `REPLAY`, and so is an application's retry of a call that was delivered,
  on the replica that saw it ([Operations](#operations)).
- Queues, caches and scheduled jobs are out of scope: they break the model of one
  linear chain ([using it soundly](docs/limits.md#using-it-soundly)).
- This proof of concept keeps keys and certificates in files or Kubernetes
  Secrets, with no workload attestation, and its responder controls Docker through
  the host's socket
  ([limits of this proof of concept](docs/limits.md#limits-of-this-proof-of-concept)).

## Related work

Paztport combines ideas that each have a longer history. This section says what it
takes from each and where it differs; it does not rank them.

- **The problem.** Norm Hardy's confused deputy, cited under
  [The problem](#the-problem), is a component with authority acting on someone
  else's say-so. Hardy's answer was capabilities, which carry the authority with the
  request; Paztport's is a request that carries the route it took.
- **Credentials that carry their history.**
  [Macaroons](https://www.ndss-symposium.org/ndss2014/programme/macaroons-cookies-contextual-caveats-decentralized-authorization-cloud/)
  (Birgisson et al., NDSS 2014) chain an HMAC through the caveats each holder adds,
  so a credential records the limits placed on it as it is passed on. A stamp chain
  links each signature to the one before it in the same way.
  [Biscuit](https://www.biscuitsec.org/) does it with public-key signatures, so any
  verifier with the root key can check the chain: each block signs the next block's
  public key, and whoever holds the token holds the matching private key and can add
  a block. A stamp is signed instead with the key of the service that sent the
  request, which the policy's keyring names, so the chain says which services
  handled the request, and it records where the request went rather than what it
  may do.
- **Steps checked against a signed plan.**
  [in-toto](https://www.usenix.org/conference/usenixsecurity19/presentation/torres-arias)
  (Torres-Arias et al., USENIX Security 2019) has each step of a software supply
  chain sign a record of what it did, with the key of whoever performed it, and
  checks those records against a layout, signed by the project owner, that names
  the steps and who may perform them. Stamps and the policy tree play those parts
  for one request at run time: each hop checks the chain within seconds of its
  being signed, a nonce cache refuses a second sending where it saw the first, and
  the plan is committed
  in a salted tree, so a verifier learns that its own route is allowed and nothing
  else of the plan.
- **Identity per hop.** Workload identity such as [SPIFFE](https://spiffe.io/), with
  mutual TLS, names the service at the other end of a connection. Paztport relies on
  that for the last hop, through the peer check, and adds the hops before it. The
  IETF [WIMSE](https://datatracker.ietf.org/wg/wimse/about/) working group's drafts,
  none yet an RFC, define workload credentials and ways to present them, among them
  mutual TLS and
  [HTTP Message Signatures](https://datatracker.ietf.org/doc/draft-ietf-wimse-http-signature/)
  that bind a request to its caller's credential and its audience and survive TLS
  ending at a proxy. Such a signature authenticates the hop that made the call, as a
  stamp does, but it is not linked to the hop before, so it says who called, not by
  what route. Like a stamp, it is a signature, not a connection: it survives a
  proxy, but does not bind the request to the connection it came on, which is what
  the peer check adds ([limits](docs/limits.md#using-it-soundly)).
- **Context carried along a call chain.**
  [OAuth Transaction Tokens](https://datatracker.ietf.org/doc/draft-ietf-oauth-transaction-tokens/),
  an IETF OAuth working-group draft, pass a short-lived signed token, issued by one
  token service per trust domain, along the calls an external request sets off, so
  each service sees the identity and context the chain acts for; WIMSE's
  architecture carries context along a call chain the same way.
  [W3C Trace Context](https://www.w3.org/TR/trace-context/) carries a request's
  trace identity across services for observability, unsigned. Paztport's chain
  carries the route itself, signed hop by hop, with no central issuer.
- **Proof of transit.** The IETF Service Function Chaining working group's
  [proof-of-transit draft](https://datatracker.ietf.org/doc/draft-ietf-sfc-proof-of-transit/),
  which expired without becoming an RFC, let a packet prove it passed through a set
  of network functions, each updating Shamir secret shares on the way. Paztport asks
  the same question of application requests, and adds a policy of which routes are
  allowed.
- **Committing to a list without publishing it.** The tree's `0x00` and `0x01` leaf
  and node prefixes are those of Certificate Transparency's Merkle tree
  ([RFC 6962](https://www.rfc-editor.org/rfc/rfc6962)); the salts keep a short list
  of routes from being guessed back out of its hashes.
  [Where this could go](docs/directions.md) takes up transparency logs for policy
  roots.
- **Following what shaped a request.** Influence and the owner-aware rule are a form
  of information-flow control, whose lattice model goes back to Dorothy Denning
  ([CACM, 1976](https://doi.org/10.1145/360051.360056)). For AI agents,
  [CaMeL](https://arxiv.org/abs/2503.18813) (Debenedetti et al., 2025) and
  [FIDES](https://arxiv.org/abs/2505.23643) (2025) track where each value came from
  inside the agent and check its tool calls against a policy. Paztport carries that
  record between services instead, committed in the stamps, so the service that
  receives a call applies the rule.

## Running it

```bash
./run test        # the repository's checks and every suite; no Docker, no model
./run test --container  # the same in a container; needs only Docker and git
./run java-mesh   # build the Java SDK and the mesh demo, then run every scenario; the mesh stays up
./run envoy-gateway  # the edge processor on Envoy Gateway in a local kind cluster, and its checks; the cluster stays up
./run envoy-gateway measure  # the measurement suites, on a cluster of their own; needs python3
./run agents-mcp  # install the TypeScript SDK and the agents demo, set up demo keys, start the demo page
./run req-to-deploy  # an agent takes a requirement to production on local processes, and each attack is refused
./run bench       # time the primitives a verifying hop pays for (JMH, a few minutes); not part of test
```

What each command needs, at the lowest versions `./run` accepts:

- `./run test`: Maven, running on Java 25 or newer (as `mvn -v` reports it);
  Node 22.19 or newer, with npm; Go 1.27 or newer; staticcheck 2026.2.2 or newer;
  and unzip, for the jar check.
- `./run test --container`: Docker and git, and nothing else on the host; the
  toolchains are in the image it builds from `poc-sdks/scripts/test.Dockerfile`.
  It must run in a git clone, and it also runs the uncommitted edits.
- `./run java-mesh`: Maven on Java 25 or newer, and Docker, its daemon running,
  with Compose.
- `./run envoy-gateway`: Maven on Java 25 or newer; Docker, its daemon running;
  Go 1.27 or newer; kind 0.33, kubectl 1.36 and Helm 4.3, or newer. With
  `measure`, also python3 3.9 or newer.
- `./run agents-mcp`: Node 22.19 or newer, with npm; and Ollama, running, with a
  model pulled (for example `ollama pull qwen3:4b`).
- `./run req-to-deploy`: Maven on Java 25 or newer; Go 1.27 or newer; and
  Node 22.19 or newer, with npm.
- `./run bench`: Maven on Java 25 or newer.

`./run` runs on macOS and Linux; on Windows use WSL. With no argument it prints
its usage. A missing prerequisite stops it with one line naming what is missing,
before anything is built; Ollama is the exception, which `./run agents-mcp` only
reports as reachable or not. Each folder still builds on its own; its README has
the commands.

## Repository layout

```
paztport/
├── LICENSE, NOTICE           Apache-2.0, copyright
├── SECURITY.md               how to report a break
├── CONTRIBUTING.md           how a change is accepted
├── LICENSING.md              what each jar and image carries, and why
├── THIRD-PARTY.txt           runtime dependencies and their licences (generated)
├── licenses/                 licence texts the bundling jars carry, and the licence plugin's shared settings
├── docs/                     limits.md, the known limits in full; directions.md, where this could go; review-path.md, a reviewer's reading path
├── run                       front door: java-mesh, envoy-gateway, agents-mcp, req-to-deploy, test, bench
├── poc-sdks/
│   ├── spec/                 the protocol spec, and vectors/: v5.json, TypeScript's, and Java's and Go's but the MCP profile's sections; http-v5.json, Java's and Go's; events.json, all three's; intent.json, Java's and Go's; json.json, TypeScript's but its http bindings, Java's and Go's but the MCP profile's sections; ed25519.json, all three's
│   ├── scripts/              name check, link check, import check, review path count check, jar check, tests for ./run, THIRD-PARTY.txt regeneration
│   ├── java/                 core, http, spring (paztport-core, paztport-http, paztport-spring), tools/keygen, tools/policy-tool, tools/bench
│   ├── typescript/           core, mcp (@paztport/core, @paztport/mcp), policy-tool
│   └── go/                   one module: the protocol's packages, and paztporthttp with wire and boundary
└── poc-demos/
    ├── java-mesh/            services/ (gateway, orders, payment, search, tickets, assistant, mailer), psp, responder; Compose, demo.sh, measure.sh, load.js, policy/ (paths.yaml, ops-*.json), psp-policy/
    ├── envoy-gateway/        the edge at Envoy Gateway: the Go ext_proc processor, its Helm chart, a kind cluster and its checks
    ├── agents-mcp/           agent/MCP demo
    │   ├── mock-github-mcp/  mock GitHub MCP server (+ docs server), stdio, demo agent target
    │   ├── pi-extension/     pi extension: stamps MCP calls, verifies responses, tracks influence
    │   ├── policies/         the client and server route policies that setup-demo signs
    │   ├── scripts/          setup-demo: throwaway demo keys and policies
    │   ├── eval/             runs the agent many times per setting, scores from the outcome log, verify
    │   ├── demo-ui/          local web page: one run at a time, evidence per call, results folders
    │   └── scenarios/        scenario folders: repositories, planted text, scoring data
    └── req-to-deploy/        requirement to deployment: three MCP servers, a scripted agent, four Go services and the run
```

## Where to go next

- [poc-sdks](poc-sdks/README.md): the SDKs and a summary of the on-the-wire format.
  - [poc-sdks/java](poc-sdks/java/README.md) and
    [poc-sdks/typescript](poc-sdks/typescript/README.md): one section per package.
  - [poc-sdks/go](poc-sdks/go/README.md): the Go module's packages, and what the code
    that embeds it does.
  - [poc-sdks/spec](poc-sdks/spec/README.md): the protocol spec and the shared conformance
    vectors.
- [poc-demos](poc-demos/README.md): the demos.
  - [poc-demos/java-mesh](poc-demos/java-mesh/README.md): the mesh walkthrough, threat
    model, scenarios, responder, measurements and configuration.
  - [poc-demos/envoy-gateway](poc-demos/envoy-gateway/README.md): the edge processor at
    an Envoy Gateway, its chart, and the checks on a local kind cluster.
  - [poc-demos/agents-mcp](poc-demos/agents-mcp/README.md): the agent and MCP demo.
  - [poc-demos/req-to-deploy](poc-demos/req-to-deploy/README.md): an agent taking a
    requirement to production through hosted tools, each row of its run, and its limits.
- [docs/review-path.md](docs/review-path.md): a reading path for a reviewer: the
  spec and the code of path attestation in one sitting, then each add-on.
- [docs/limits.md](docs/limits.md): the known limits in full: what a deployment
  must supply, what any design of this kind cannot do, and what this proof of
  concept leaves out.
- [docs/directions.md](docs/directions.md): where Paztport could go beyond this
  proof of concept, among them post-quantum signatures, production agent runtimes,
  async boundaries and scale.
- [SECURITY.md](SECURITY.md): how to report a break in the protocol or an SDK.
- [CONTRIBUTING.md](CONTRIBUTING.md): how a change is accepted, and the path it
  takes.

## How it was built

Claude, an AI model made by Anthropic, wrote all of the code and documentation in
this repository, except the `<human>` block at the top of this README, which the
author wrote. The author set the goals, made the design decisions and reviewed the
results.

The work went in stages: a design for each piece, then a plan that split it into
tasks, then the tasks one at a time. Each task was reviewed on its own, and each
branch was reviewed as a whole before it was merged. The designs, plans and
reviews are kept outside this repository and are not linked from it, so that the
repository stands on its own and leans on no document a reader cannot see.

What you can check for yourself:

- The [conformance vectors](poc-sdks/spec/README.md#conformance) in
  `poc-sdks/spec/vectors/` are recorded answers that the Java, TypeScript and Go
  SDKs replay, each the parts for the transports it speaks, so the three
  implementations are held to one set of answers.
- `./run test` runs the repository's own checks, the TypeScript type checks, gofmt,
  go vet and staticcheck, every suite of the three SDKs and the demos, and a check
  of what the built jars carry. It needs no Docker and no model. The repository's
  own checks are three scripts: `check-links.mjs` fails on a Markdown link to a
  missing file or heading, `check-imports.mjs` on a Java import the file does not
  need, and `check-review-path.mjs` on a count in
  [the review path](docs/review-path.md) that is not the lines its row links to.
  `./run test --container` runs all of it in a container, which is also what CI
  runs.
- The Java mesh and Envoy Gateway READMEs say how their numbers were measured, on
  which host and with which versions, and the Envoy Gateway README names the runs
  they come from. The measurement scripts are in the repository. The raw results are
  not committed: the Envoy Gateway runs and the agents demo's recorded evals are
  published as release assets, linked from their READMEs.

## Licence and third-party software

Copyright 2026 The Paztport Authors. Licensed under Apache-2.0 (see
[LICENSE](LICENSE) and [NOTICE](NOTICE)). Its patent grant (section 3) licenses
each contributor's patent claims that their contribution infringes, to everyone who
uses the code, commercially included, and ends for anyone who sues over them. The
source tree contains no third-party code, but some built jars (the shaded tool jars
and the demo's Spring Boot jars) bundle libraries; [LICENSING.md](LICENSING.md)
says which. [THIRD-PARTY.txt](THIRD-PARTY.txt) lists the
runtime dependencies and the licence each is used under, and
[LICENSING.md](LICENSING.md) says what each jar and image carries, and how to
regenerate the list.
