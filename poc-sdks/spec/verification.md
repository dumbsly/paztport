# Verification

How a receiver checks a chain and its blocks: the live order, freshness and replay, the receiver and peer checks,
who a result names, the MCP and HTTP checks around the live order, the two modes and what a refusal carries, the
offline order for recorded chains, and the reason codes; then how a responder checks the events it is sent. The
bytes are in [wire.md](wire.md).

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as described in RFC 2119.

Contents: [Inputs](#inputs) · [The live order](#the-live-order) · [Freshness and replay](#freshness-and-replay) ·
[Receivers, the peer and attribution](#receivers-the-peer-and-attribution) ·
[The MCP server and client](#the-mcp-server-and-client) ·
[HTTP requests and responses](#http-requests-and-responses) · [Modes and refusals](#modes-and-refusals) ·
[Offline verification](#offline-verification) · [Reason codes](#reason-codes) ·
[Receiving an event](#receiving-an-event) · [Guidance for a responder](#guidance-for-a-responder)

## Inputs

A verifier MUST fail closed: a malformed input is a typed rejection, never an exception out of the verifier and
never a pass. Every input below comes from the verifier's own configuration or its transport, never from the
request.

| Input | Meaning |
|---|---|
| `stamps` | The chain as received. |
| `expectedBind` | The binding the receiver computed for what it received ([wire.md](wire.md#bindings)). |
| `blocks` | The [blocks](wire.md#blocks) received with the chain. For a request, their token's bytes, read by check 9a; an absent token is one empty block per stamp. For a response, as its section says ([MCP](#the-mcp-server-and-client), [HTTP](#http-requests-and-responses)). |
| `proof` | The route proof received with the chain, or none: an absent proof, or one that fails step 1 of the [proof checks](wire.md#proof-object). |
| `receiver` | What the last stamp's `rcv` must name: the receiver's own name, or for a response, the calling client's `svc`. |
| `receiverInRoute` | Whether the route ends at `receiver`: true for a call, false for a response. |
| `peer` | Optional; null is the same as absent. The sender the transport authenticated, `{ svc, inst }`: its service name and its network address, for example from an mTLS certificate. |
| `keyrings` | One or more keyrings, each verified against its policy key ([wire.md](wire.md#the-signed-keyring)): service name to public key, a [key text](wire.md#suites). Only those current are used. A key is looked up by own name only: inherited or default entries MUST NOT match. A key in a suite the verifier does not implement, or whose bytes are not a key of its suite, is the service's key still, and verifies nothing. Keys are compared as text. |
| `roots` | One or more pinned signed roots, each with its `rootId`, verified against its policy key ([wire.md](wire.md#the-signed-root)). Only those current are used. |
| `policyNotAfter` | The last moment the policy owner vouches for some keyring and some root: the earlier of the latest keyring `notAfter` and the latest root `notAfter`. |
| `allowedOrigins` | The services that may sign an origin stamp. |
| `allowedExtensions` | Optional: a set of [extension names](wire.md#blocks), or unset. The names this verifier carries. |
| `actsOn` | A set of extension names: the extensions this service acts on. |
| `sess` | The session id every stamp must carry. |
| `nonces`, `nonceKey` | The replay cache and this chain's key in it. |
| `now` | The verifier's clock, in ms since the Unix epoch. |

A keyring or root is current when `now` is at most its `notAfter`; a non-finite `now` leaves every one current, for
check 7 to refuse.

`allowedExtensions` is the verifier's own setting, not part of the signed policy, and the signed root does not change
with it. Unset, the verifier carries any name. It limits names, not what a hop puts inside an item, so it is hygiene
for an owner who wants it, not a control on what a hop claims. It is kept out of the policy so that a new extension
can be tried without first updating every verifier, as a list that every verifier enforced would require. When it is
set, every name in `actsOn` MUST be in it, since a service cannot act on an extension its own list refuses.

## The live order

A live verifier runs these checks in this order, and the first that fails is the result. The order is part of the
protocol: two implementations that order the checks differently disagree. `v5.json`'s `verify` pins the code each case
gives, cases that fail two checks at once among them.

| # | Check | Fails with |
|---|---|---|
| 0 | `now` is at most `policyNotAfter`. A missing `policyNotAfter`, or one that is not an integer in [0, 2<sup>53</sup> − 1], fails. A non-finite `now` is left to check 7. | `POLICY_EXPIRED` |
| 1 | The chain reads from its bytes ([wire.md](wire.md#chains)): the JCS bytes of a non-empty array of version 5 stamps, each with exactly a stamp's members ([field rules](wire.md#stamp-field-rules)). A stamp whose `v` is not 5, a stamp of versions 1 to 4 included, or that has any other member, does not read. | `CHAIN_MISSING` |
| 2 | The origin's `svc` is in `allowedOrigins`. | `BAD_ORIGIN` |
| 3 | For each stamp in order: its `svc` has a key in a current keyring, and its signature verifies, by the key's [suite](wire.md#suites), under one of the keys the current keyrings give it (`BAD_SIGNATURE`), and its `prev` is `""` for the origin and the hash of the `sig` of the stamp before it otherwise ([wire.md](wire.md#chains)) (`BROKEN_LINK`). A key that cannot be used verifies nothing, so a service with no other key fails as under a wrong key. | `BAD_SIGNATURE`, `BROKEN_LINK` |
| 4 | Only after the whole chain passes check 3: each stamp's `rcv` is the next stamp's `svc`, or that `svc` then `#` and an operation ([wire.md](wire.md#chains)), and the last stamp's `rcv` is `receiver`. | `BINDING_MISMATCH` |
| 5 | Every stamp carries the origin's `rid`. | `RID_MISMATCH` |
| 6 | Every stamp carries `sess`. | `SESSION_UNKNOWN` |
| 7 | Freshness: the last stamp's `ts` is within `CALL_MAX_AGE_MS` of `now`, either way; the origin's `ts` is at most `RUN_MAX_AGE_MS` before `now` and at most `CALL_MAX_AGE_MS` after it. A non-finite `now` or limit fails. | `EXPIRED` |
| 8 | The last stamp's `bind` equals `expectedBind`. | `BINDING_MISMATCH` |
| 8b | The stamp whose `rcv` is the route's last node, the last stamp when `receiverInRoute` and otherwise the one before it, has a `proof` equal to the [commitment](wire.md#the-proof-commitment) of the `proof` received, or `""` when none was received. A chain with no such stamp fails. | `PROOF_MISMATCH` |
| 9a | `blocks` reads as an array of [blocks](wire.md#blocks), for a request from its token's bytes, with one block per stamp, and each block's commitment equals its stamp's `ext`. | `EXTENSION_MISMATCH` |
| 9b | When `allowedExtensions` is set, every name in any block's `items` or `requires` is in it. | `EXTENSION_NOT_ALLOWED` |
| 9c | Every name in the last block's `requires` is in `actsOn`. | `EXTENSION_REQUIRED` |
| 10 | With a `peer`, `peer.svc` equals the last stamp's `svc`. | `PEER_MISMATCH` |
| 11 | The nonce cache remembers keys for at least `RUN_MAX_AGE_MS` + `CALL_MAX_AGE_MS`, and `nonceKey` is new to it. A new key is recorded. | `REPLAY` |
| 12 | The route, the origin's `svc` then each stamp's `rcv`, the last left off unless `receiverInRoute` ([wire.md](wire.md#routes)), is proven against a current pinned root, the one the proof's `rootId` names ([proof checks](wire.md#proof-object)). | `PATH_NOT_ALLOWED` |

Otherwise the result is `OK`.

On `OK` the verifier hands the service, for each name in `actsOn`, one entry per stamp in chain order: the stamp's
`svc`, and either that its block does not name the extension ([wire.md](wire.md#blocks)), a block that only
requires it included, or the items its block holds under it.

**What a request served without verifying is handed.** A service that serves a request it did not verify, in audit mode
after a failure or because it verifies no requests under a mode, where its live order did not give `OK` or it runs
none ([HTTP](#http-requests-and-responses)), is handed the same where the chain read and check 9a held, but as not
verified, and when `allowedExtensions` is set only the items under names it holds. Where the chain did not read, nothing
is handed on. A request whose blocks fail check 9a is never served over HTTP ([HTTP](#http-requests-and-responses)), and
over MCP, in audit mode, runs with nothing handed on ([Modes and refusals](#modes-and-refusals)). In an unsafe session,
over MCP or HTTP, the server believes nothing from the call and nothing is handed on
([sessions.md](sessions.md#over-http)). `actsOn` and `allowedExtensions` are the service's configuration whether or not
it has a verifier. The core reads no item; what an item means, and what the service does with it, verified or not, is
its extension's to say.

Only the direct caller's `requires` binds the receiver: check 9c reads the last block alone, so the `requires` of
an earlier block binds no hop after the one it was sent to ([wire.md](wire.md#blocks)). A response is checked by
the same tests, with the caller's own `allowedExtensions` and `actsOn`. Its last block is the responder's, so check
9c holds the caller to what the responder requires of it.

**A response that fails check 9c is refused by the caller**, over MCP and HTTP alike: it is not handed to the
application, and the call fails with `EXTENSION_REQUIRED`. The responder's handler has already run, so the caller
MUST NOT retry the call on this ground; a caller whose application may repeat the call itself, as a model may, tells
the application that the handler ran. Only check 9c does this, since it is how a responder whose claims must not be
lost keeps a caller that would drop them from using the response. A response that fails any other check is used, as
not verified, and what an extension makes of an unverified response is the extension's to say. A caller with no
verifier never runs the check, so it cannot refuse, and a responder learns nothing either way.

Why this order:

- **The verifier's own policy first.** Check 0 is about the verifier's configuration, not the request, so it
  precedes even reading the stamps: past `policyNotAfter` no keyring, or no root, says any longer which keys or
  routes the policy owner allows, and no later check means anything against them. It names no one (see
  attribution below). It also spends no nonce key.
- **Receivers after the signature loop.** A bad signature or link anywhere always beats a bad `rcv`, so a
  forged chain is reported as forged, not as misdirected.
- **A receiver mismatch is `BINDING_MISMATCH`.** `rcv` is part of what the stamp binds: a chain signed for
  another receiver is bound to another request, exactly as a chain spliced onto another body is.
- **A block is matched to its stamp before any name in it is believed.** Check 9a runs before 9b and 9c, so every
  name they read is one that its block's signer committed to, not one a later hop put there.
- **The proof is matched to its stamp before the route is judged, and before the peer and the nonce.** Check 8b
  comes once the chain is known to be signed, for this receiver, fresh and bound to this request, so the `proof` it
  reads is one its signer committed to. Check 12 then judges the route on exactly the proof, or the absence of one,
  that the signer signed for. Only one stamp's `proof` is compared: an earlier stamp committed to the proof for a
  shorter route, which this verifier never sees ([wire.md](wire.md#the-proof-commitment)).
- **The peer after the signatures.** Check 10 is a string comparison and check 3 is a signature per stamp, but
  running check 10 first would save that work only on a request that fails it. Under mutual TLS only a sender
  holding a valid certificate reaches the verifier, and such a sender can name itself as the last signer and fail
  check 3 instead, so an earlier check 10 would not cap the signature work a sender can cause. In this order a forged
  chain is reported as forged, whatever connection it came on, as with the receivers above; with a peer, every
  result names that peer either way.
- **The peer before the nonce, and the route after it.** A nonce key is recorded only once the sender is known to
  be the signer, and before the route is judged. A request from any other peer that passes checks
  1 to 9c is `PEER_MISMATCH` before the nonce is touched, so a captured request sent again by someone else spends
  nothing and blames no signer; only the right peer's request reaches checks 11 and 12. Nor does a request whose
  proof was dropped or altered on the way spend a key: it fails check 8b, before the nonce is touched, so the
  genuine request arriving after it is not `REPLAY`.
- **The cache is checked before it is spent.** A cache that forgets sooner than the run window and the call window
  together could forget a key while its origin is still accepted, so it fails closed before recording anything
  ([Freshness and replay](#freshness-and-replay) says why it is those two together).

## Freshness and replay

| Constant | Value | Meaning |
|---|---|---|
| `CALL_MAX_AGE_MS` | `5000` (5 s) | How far the last stamp's time may be from `now`, either way, and how far the origin may be in the future. |
| `RUN_MAX_AGE_MS` | `1800000` (30 min) | How long a run's origin stays usable. An agent run reuses one origin for many calls, so the origin may be older than one call window. |
| `NONCE_TTL_MS` | `1805000` (30 min 5 s) | How long a nonce cache remembers a key under these windows: `RUN_MAX_AGE_MS` + `CALL_MAX_AGE_MS`. A verifier's cache MUST remember a key for at least its own run window and call window together. |

Inside one HTTP mesh a request tree is a single call, not a run, so a mesh verifier MAY set `RUN_MAX_AGE_MS` to
`CALL_MAX_AGE_MS`: the origin's stamp is then held to the call window too. The Java starter does by default: both
are `paztport.max-age-ms` (5000) unless `paztport.run-max-age-ms` sets the run's apart, as the Java mesh does
(30 s) for the six services a support ticket crosses, where five hops started cold can take longer than 5 s. A
mesh's stamps carry `sess = ""`, since a mesh opens no session.

**Why the run window and the call window together.** A key is spent for as long as its origin can still be
presented. Check 7 accepts an origin's stamp from `CALL_MAX_AGE_MS` before its `ts` to `RUN_MAX_AGE_MS` after it, and
holds only the last stamp to the call window. The last signer chooses that stamp's `ts`: it can sign the same call
again, a minute later, under the same origin, and the new stamp is fresh. Only the nonce key, which holds no time,
says the call was already made, so a cache that forgot the key before the origin lapsed would let a compromised
caller make the call again, once for each time the cache forgot. A key first recorded at the earliest moment its
origin is accepted, and remembered for the two windows together, is remembered until the origin lapses. Where a mesh
sets the run window to the call window, that is twice the call window (10 s); where it sets the run window apart, as
the Java mesh does, the cache is as much longer (35 s). A verifier MUST NOT run with a cache that remembers for
less: check 11 refuses every request under one.

The nonce key names the request and the direction, so a call, its response and a local step with the same ids
can't spend each other's keys. It is the JCS text of an array of strings, written as RFC 8785 writes strings, as for
[hashed content](wire.md#hashed-content): a key is the verifier's own text, not an object that travels, so a call id
holding a noncharacter, which MCP's own JSON may carry, still has a key. A lone surrogate has none, and a call id
holding one has failed its binding first (`BINDING_MISMATCH`):

| Chain | `nonceKey` |
|---|---|
| MCP tool call, server side ([MCP profile](README.md#the-mcp-profile)) | `JCS([rid, callId, "req"])` |
| MCP response, client side ([MCP profile](README.md#the-mcp-profile)) | `JCS([rid, callId, "resp"])` |
| Local step ([MCP profile](README.md#the-mcp-profile)) | `JCS([rid, callId, "local"])` |
| HTTP request (receiver side) | `JCS([rid, lastSvc, lastRcv, "req"])`, or `JCS([rid, lastSvc, lastRcv, keyValue, "req"])` |
| HTTP response (caller side) | `JCS([rid, lastRcv, "resp"])`, or `JCS([rid, lastRcv, keyValue, "resp"])` |

JCS escapes every string and keeps the elements apart, so no part of a key needs a rule against a delimiter, and two
keys with different parts never share their text. `rid` is the origin's `rid` and `callId` the call's
`paztport/callId` (for a local step, the tool call id). `lastSvc` is the request chain's last signer and `lastRcv`
the receiver its last stamp names, with the operation when it names one; at the caller, the chain is the one it
sent. The second form is for a chain whose last stamp names an operation with a `key`, and `keyValue` is the call's
[key value](wire.md#operations). An HTTP call has no call id, so its keys name the caller and the receiver instead:
a service calls a given receiver, or a given operation of it, at most once per request tree, and an operation with a
key at most once per request tree for each key value; a second such call is `REPLAY`, on the replica that saw the
first, for as long as the tree's origin is accepted (above). Calls to two operations of one
receiver spend two keys, and so do calls for two items of one keyed operation. An origin is not held this way: it
mints each `rid`, so its second sending is a new request tree, as is an egress's boundary stamp at a partner
([sessions.md](sessions.md#between-organisations)).

**Replicas and duplicates.** A stamp is good only for its receiver and its request, and with a peer (check 10) only on
the last signer's own connections; these hold whatever cache a receiver keeps. The nonce cache adds one thing: it
refuses the last signer's second sending of a request, and its second call under the same key however it is
stamped, for as long as the request's origin is accepted, but only where the cache saw the first. A
service run as several replicas, each with its own cache, or whose cache is lost when it restarts, can serve a second
sending. That is duplicate delivery, as a client's retry is, and the receiving application handles it as it handles any
retried request, by idempotency keyed on the delivery: the verified chain's `rid`, its last signer and the receiver its
last stamp names, with the operation when it names one, and the key value when that operation has one, name it, the
last stamp's `bind` says which request it was, and, with a peer, no one but that signer can send it. A service that
must also hold a compromised caller to each key once per request tree, whatever its replica count, shares one expiring
cache across its replicas. A session's cache is not shared: a session lives on one replica. A cache that cannot answer
gives no verdict: a receiver in `enforce` refuses the request as unavailable (HTTP 503), and one in `audit` serves it
and records the failure.

## Receivers, the peer and attribution

**The receiver checks.** Every stamp names the hop it was handed to (check 4). So a chain
forwarded unchanged to a service it was not signed for fails `BINDING_MISMATCH`, wherever it is sent, before
the route is looked at. A receiver MUST supply its own name as `receiver` from its configuration, never from the
request (over HTTP, with the operation it will dispatch the request to:
[below](#http-requests-and-responses)). For a call that name is also the end of the route. For a response,
`receiver` is the caller's own `svc` and `receiverInRoute` is false, so the route ends at the last signer. Over MCP
that route is the server's own hops, and the client is not on it. Over HTTP it is the request's own route, the
caller included, because the response stamp extends the chain the caller sent.

**Naming the receiver.** The caller MUST stamp the receiver's policy name as the last stamp's `rcv`: the name the
receiver supplies as `receiver`, under which the policy owner's keyring and routes know it. Over HTTP it also
names the receiver's [operation](wire.md#operations) when it holds the receiver's table. A stamp that names the
destination any other way, by an address, an alias or a port, fails check 4 at an honest receiver
(`BINDING_MISMATCH`). How a caller maps a destination to that name is its deployment's configuration, never
something the request or the destination says. Over HTTP that name, without any operation, is the caller's
`<target>`: the service the response stamp must be by. An egress names its partner's entry service by configuration
([sessions.md](sessions.md#between-organisations)). (The Java and Go SDKs
take the name from the URL's host by default, its ASCII letters in lower case; a host that is not ASCII gets no
name: [Java SDK README](../java/README.md#outbound-calls-and-response-checks).)

**The peer check.** A transport that authenticates the sender (mTLS, for example) SHOULD pass it as `peer`. Check
10 then requires the last signer to be that sender. Only `svc` is compared: a certificate is issued per
service, not per instance, and `peer.inst` is the transport's address for the sender, not a signed value. With
no peer, check 10 is skipped.

**Attribution.** Every result carries `suspectSvc` and `suspectInst`, the party a responder may act against. It
goes to the verifier's own logs and to its [events](wire.md#events), never to the caller in a refusal
([Modes and refusals](#modes-and-refusals)):

- **`POLICY_EXPIRED` names no one**, peer or not: expiry is the verifier's own material running out, not
  anything the sender did.
- **With a peer**, every result of checks 1 to 12 names the peer, `OK` included:
  `suspectSvc = peer.svc` and `suspectInst = peer.inst`. The transport authenticated that sender, so it is the
  party that really sent this request, whatever the chain says. The MCP wrappers' own pre-checks, below, run
  before the live order and name no one.
- **Without a peer**, only `OK` and a call's `PATH_NOT_ALLOWED` name a suspect: `suspectSvc` is the last stamp's
  `svc` and `suspectInst` its `inst`. By then the signatures, links, receivers, times, binding, proof commitment,
  blocks and replay checks have held, so that service's key really signed this request for this receiver, with
  this proof. Every other result leaves both empty, because the name would be unsigned, or the genuine stamp would
  belong to another request (a replayed or altered capture).
- **`PATH_NOT_ALLOWED` is attributable. Without a peer a call's names the last signer, and a response's names no
  one.** A call (`receiverInRoute`) reaches check 12 only with exactly the proof, or the absence of one, that its
  last stamp committed to (check 8b). So no one who carried the request, or sent a captured one again, can have
  dropped or altered the proof: the last signer signed for a route the policy does not hold, with that proof or
  with none. Who sent this copy of the request, without a peer, the result does not say. On a response the stamp
  that committed is not the last: over HTTP it is the caller's own request stamp, and over MCP the stamp that hands
  to the last signer. The last signer of a response signed for no proof, so its unproven route names no one. With a
  peer the result names that peer, as every result of checks 1 to 12 does.
- **`PROOF_MISMATCH` is attributable, though without a peer it names no one.** The proof received is not the one
  its stamp signed for, and a proof travels beside the chain, as the blocks do: whoever carried the request, or
  sent a captured one again, could have dropped or altered it, so no signer is at fault. With a peer the transport
  says who sent the request as it arrived, proof included, so the result names that peer.
- Without a peer, `suspectInst` is the signing service's own claim. Its key proves the service, not the
  instance.
- **`EXTENSION_MISMATCH` is attributable**, though without a peer it names no one, as `PROOF_MISMATCH` does: an
  honest sender forwards the blocks unchanged, and every hop that serves a request over HTTP, where hops forward
  the blocks they receive, has matched each block to its stamp first
  ([HTTP requests](#http-requests-and-responses)), so a block that does not match its stamp was altered or dropped
  by the sender.
  **`EXTENSION_NOT_ALLOWED` and `EXTENSION_REQUIRED` never are** ([attributable](wire.md#the-event)): like
  `POLICY_EXPIRED`, they report configuration, and two honest services can hold different settings. With a peer
  they name the peer, as every result of checks 1 to 12 does.
- **An extension's own refusal names no one**, peer or not, and is never attributable: a refusal of a sound chain
  for what shaped it is about content, not compromise, and an item that does not read may come from a sender that
  passed it along and could not have read it. These are the codes an extension gives
  ([Reason codes](#reason-codes)). The service logs the signer of the offending block for its operator.

## The MCP server and client

This section belongs to [the MCP profile](README.md#the-mcp-profile).

The MCP transport wraps the live order with checks of its own, before the chain is verified. The TypeScript
MCP wrappers (`verifyCall`, `verifyMcpResponse`, `McpServerSession.checkCall`) pass no peer, because stdio has
no TLS, so for MCP over stdio check 10 is skipped, and the peer check is core's.

**A tool call, on the server.** The server checks a call only in an attested session
([sessions.md](sessions.md#status)), against the client's root and keyring from the
handshake, with `allowedOrigins` = the client's origin service, `receiver = mcp:<serverId>.<tool>`,
`receiverInRoute = true`, `blocks` = `paztport/extensions`, its own `allowedExtensions` and `actsOn`, and
`nonceKey = JCS([rid, callId, "req"])`. In order:

1. `params` is an object with a string `name` and an object `_meta`, the name holds no `/` or `|`, the server
   id no `/`, `|` or `.`, `paztport/callId` is a string, and `paztport/chain` is a token that reads as a chain
   ([wire.md](wire.md#mcp)) (`CHAIN_MISSING`). The proof and the blocks are read from their tokens by the live
   order; a member that is not a string is read as a token that does not read.
2. The `tools/call` binding can be computed (`BINDING_MISMATCH`).
3. The live order, 0 to 12, with `policyNotAfter` the earlier of the client root's `notAfter` and
   `clientKeyringNotAfter`.
4. The server reports `PATH_NOT_ALLOWED` against the client's policy as `CLIENT_PATH_NOT_ALLOWED`, so its logs
   tell the client's policy from its own. The result is otherwise unchanged, its suspect included.

Only when the call verifies is the server handed its extensions' items as verified
([the live order](#the-live-order)); an audit-mode server that runs a call that failed is handed them as not
verified, or nothing, as the same section says. Then the server decides on the call
([sessions.md](sessions.md#the-server-decision)). A refusal is answered as a result with `isError: true` and the
token of its verdict in `paztport/verdict`, and is not signed.

**A response, on the client.** The client checks a response only in an attested session, against the server's
root and keyring from the signed handshake reply as read
([sessions.md](sessions.md#the-reply)), with `allowedOrigins` = the server's entry
service as the client's own configuration names it (`["mcp-entry"]` in the agents demo), never a value from the reply,
`receiver` = the client's own `svc`,
`receiverInRoute = false`, `blocks` = the attestation's `blocks`, its own `allowedExtensions` and `actsOn`, and
`nonceKey = JCS([rid, callId, "resp"])`. In order:

1. The call's `rid` and `callId` are strings, `callId` holds no `\n`, and `_meta["paztport/attestation"]` is a token
   whose attestation reads ([wire.md](wire.md#mcp)): an object with exactly a `blocks` that reads as an array of
   [blocks](wire.md#blocks), a `chain` of stamps, a `proof` that reads as a [proof object](wire.md#proof-object)
   and a string `resultHash` (`CHAIN_MISSING`); a proof that does not read is not taken as no proof. A `blocks`
   with another count than the chain's stamps reads, and is left to check 9a.
2. The first stamp's `rid` is the call's (`RID_MISMATCH`).
3. `resultHash` equals the result binding of the result received (`BINDING_MISMATCH`).
4. The live order, 0 to 12, with `expectedBind` = the [response binding](wire.md#bindings) of `resultHash` and
   the call id, and `policyNotAfter` the server root's `notAfter`, or in the entry-key form the earlier of it and
   `serverKeyringNotAfter`. In the policy-key form the keyring carries no signature of its own, only the reply's.
   The route leaves the receiver off, so check 8b reads the stamp before the last: that stamp, the entry
   service's in a server of two hops, commits to the attestation's `proof`, and the response stamp's own `proof`
   is not compared.

What a response's blocks hold counts for the client only when the whole response verifies. A response that fails
check 9c is refused, and the call fails ([the live order](#the-live-order)).

**A verdict, on the client.** A refusal is unsigned by design: it can only withhold a result, never add a
claim. A client reads a result's `paztport/verdict` from its token ([wire.md](wire.md#mcp)). It MUST treat a
result with a non-audit verdict as "the tool did not run" and record nothing from it, and MUST treat one whose
verdict does not read, a value that is not a token included, as a refusal with the reason `UNKNOWN`, never as a
result or an audit note. A verdict's `reason` is server data that can reach a model, so a client MUST keep it only
when it is one of these codes, and MUST replace anything else, `OK` included, with `UNKNOWN`:

`CHAIN_MISSING`, `BAD_ORIGIN`, `BAD_SIGNATURE`, `BROKEN_LINK`, `EXPIRED`, `RID_MISMATCH`, `BINDING_MISMATCH`,
`PROOF_MISMATCH`, `REPLAY`, `PATH_NOT_ALLOWED`, `SESSION_UNKNOWN`, `EXTENSION_MISMATCH`, `EXTENSION_NOT_ALLOWED`,
`EXTENSION_REQUIRED`, `CLIENT_PATH_NOT_ALLOWED`, `INFLUENCE_MISMATCH`, `INFLUENCE_DENIED`, `UNSAFE_SESSION`,
`SCOPE_DENIED`, `UNCHECKABLE`, `PEER_MISMATCH`, `POLICY_EXPIRED`.

That is every [reason code](#reason-codes) except `OK`; the offline-only `TIME_MISMATCH`, `PROMPT_MISMATCH`,
`OUTSIDE_SESSION`, `RULES_MISMATCH` and `VERDICT_MISMATCH`; and `INTENT_MISMATCH`, `INTENT_MISSING`
and `INTENT_DENIED`, which are given over HTTP only ([intent.md](intent.md)).

## HTTP requests and responses

[wire.md](wire.md#http) has the headers. Inside a mesh there is no handshake: its services pin one policy key, root
and keyring in advance, and `sess` is `""`. Between organisations there is one
([sessions.md](sessions.md#over-http)), and the partner verifies as below with these inputs.

**A request, at the receiver.** The receiver runs the live order, 0 to 12, with `receiver` = its own name,
then, when the last stamp's `rcv` names an operation, `#` and the operation the receiver will dispatch the request to
(its own name alone when that is none in its [table](wire.md#operations)),
`receiverInRoute = true`, `expectedBind` = the HTTP binding of the request received, over the raw path and query,
`blocks` = `X-Path-Extensions`, `proof` = `X-Path-Proof`, its own `allowedExtensions` and `actsOn`, and
`nonceKey` = the request's key from the table above, with the key value it read when the operation it supplies has
a `key`. A header that is present but does not decode is left to the check that reads it: an unreadable chain is
`CHAIN_MISSING`, unreadable blocks are `EXTENSION_MISMATCH`, and an unreadable proof is no proof, so
`PROOF_MISMATCH` where the last stamp commits to one (check 8b) and `PATH_NOT_ALLOWED` where it holds `""`.
Whatever it verifies, it never serves a request whose blocks fail check 9a (below).

**A service never serves a request whose blocks fail check 9a.** A hop that extends the chain MUST send the
blocks it received unchanged, then its own ([wire.md](wire.md#blocks)), whether or not it verifies: a service that
served a request while dropping or altering a block would hide a claim from every later hop, and would hand its
extensions items that do not match their stamps. So, in any mode and whether or not the service verifies:

- In enforce mode verification refuses such a request: `403` with the first failing check's code,
  `EXTENSION_MISMATCH` when that is check 9a.
- Every other service about to serve a request applies check 9a itself whenever the chain read, whatever else
  failed or was never checked, and answers `400 {"reason":"EXTENSION_MISMATCH"}` when it fails. That is a service
  in audit mode, after any failure, and a service that verifies no requests under a mode: one with no verifier,
  one that runs the live order only to decide whether to attest ([Who attests](#http-requests-and-responses)), and
  one on which Paztport is off. Check 9a needs no key: it reads the blocks and hashes each one.
- Where the chain did not read, such a service has no stamps to match the blocks to, so they must still read as an
  array of blocks, or the same `400`.

A service that verifies no requests under a mode still extends the chain it received: it sends the blocks it
received unchanged, then its own. An origin starts a new request tree, so it carries neither the chain nor the
blocks a request brings, and has nothing to drop. Nor does the rule reach a call in an unsafe session, at a partner
or an MCP server: the server reads neither the call's chain nor its blocks and believes nothing from it
([sessions.md](sessions.md#over-http)), so nothing is forwarded or handed on, and there is nothing to match.

`http-v5.json` pins the rule. In enforce mode, `rules.requests` pins blocks that do not decode, and none where the
stamps commit to blocks, each `403` `EXTENSION_MISMATCH`. `rules.servedUnverified` pins every other service about to
serve. Each of these is `400 {"reason":"EXTENSION_MISMATCH"}`: in audit mode after a failure, a block altered, no blocks
where an `ext` is not `""`, blocks that do not decode and blocks that are JSON `null`; where the chain did not read,
blocks that are an object; and a block altered at a service that verifies only to attest, at one with no verifier and at
a hop that is off. Each of these is served: in audit mode after a failure, blocks that match their stamps, and none
where every `ext` is `""`, whether the header is absent or holds only spaces and tabs ([wire.md](wire.md#http)), their
items handed on as not verified, as at a service with no verifier whose blocks match; where the chain did not read,
blocks that are an array, and no chain and no blocks, with nothing handed on; and a chain that verifies at a service
that verifies only to attest, handed on as verified. A last block requiring an extension the service does not act on is
`403` `EXTENSION_REQUIRED` in enforce mode and served in audit mode, since check 9c follows the mode; and an origin sent
blocks that are an object is served, since it carries neither the chain nor the blocks.

**The receiver's operation.** The receiver's operation is the handler its framework will run. It works it out from its
own routing before it verifies, and, where its framework lets later code route a request on after the receiver has
verified it, confirms it again as the first handler is about to run; it never takes it from the request. So a chain that
names another operation than the one the request will reach fails check 4, `BINDING_MISMATCH`, as a chain signed for
another receiver does, and spends no nonce key; a handler found at that second look to be another operation is refused
the same way, and its answer is never attested. Where it confirms its operation that second time, it attests only an
answer whose handler it confirmed: an answer written before any handler ran, or by code its routing does not see, is not
attested. When the operation it supplies has a `key`, it reads the key value from the request target by that operation's
template ([wire.md](wire.md#operations)); a request with none fails check 4, `BINDING_MISMATCH`, and spends no nonce
key. Where it confirms its operation a second time, it reads that operation's key value again from the request as it
reaches the handler, and a request with another key value, or none, is refused the same way as one reaching another
operation. A receiver whose chain names no operation reads no key value and supplies its own name alone, and the policy
says whether a route that names no operation is allowed.

Only the receiver can confirm its operation: a later verifier sees the operation a chain names, not the handler that
ran. So where a hop serves a request it does not refuse (in `audit` mode, or without verifying), a chain that names
another operation than the one that hop dispatched to travels on, and later hops accept it, where a chain signed for
another receiver fails check 4 at every later hop.

**At a partner, in an attested session.** The verifier is the session's own: its config is the keyring and root the
client presented in the handshake, pinned under the client policy key the partner pinned, with `sess` = the session
id, the client's allowed origins, and the partner's own windows and nonce cache. A keyring or root past its `notAfter`
at the handshake makes the session unsafe ([sessions.md](sessions.md#status)), so no verifier is built on it; and once
the session's material expires, every call in it is `POLICY_EXPIRED`. The inputs are the same as above, with
`receiver` = the partner's entry service, `receiverInRoute = true` and `peer` the authenticated client, who MUST be
the boundary stamp's signer. The chain is one stamp, `prev` is `""`, its `proof` commits to the proof received (check
8b), and `expectedBind` and `blocks` are of the request received. The session is the one `X-Path-Session` names, and
only when the peer it was opened by, the certificate's issuer and name, is this call's
([sessions.md](sessions.md#over-http)). In an unsafe session there is no verifier and nothing is verified. A replica's
sessions share its one in-memory nonce cache, keyed as above.

**The peer under mTLS.** When the request came with a client certificate the TLS layer verified, the receiver
passes it as `peer`: `peer.svc` is the certificate subject's common name when it has exactly one, and `""`
otherwise, so a certificate with none or several fails check 10 (`PEER_MISMATCH`) rather than picking one;
`peer.inst` is the TCP address the connection came from. With no client certificate there is no peer.

So, for the peer check, a service's client certificate:

- MUST be issued by a CA the receiver's TLS layer trusts to name that organisation's services, since the
  receiver takes the name it carries as authenticated;
- MUST carry the service's name, exactly as the keyring names it, as the subject's only common name (OID
  2.5.4.3), and that value MUST be a UTF8String or a PrintableString. Nothing else in the certificate is read for
  it, not a subjectAltName nor the organisation.

The receiver reads `peer.svc` from the subject exactly as the certificate encodes it: the subject's DER bytes
within the certificate's `TBSCertificate`, which are the bytes the CA's signature covers. It MUST NOT read it from a
string rendering of the subject, nor from a subject its X.509 library has parsed and encoded again, since a
re-encoding can make a subject the steps below refuse look well formed (the JDK's `X500Principal`, for one,
encodes a non-DER subject again as DER). Implementations that follow these steps read the same name from the same
certificate:

1. **Finding the subject.** The `TBSCertificate`'s encoding is one `SEQUENCE` (identifier octet `0x30`) with
   nothing after it. Within it the receiver passes over, in order: the version, present exactly when the first
   identifier octet is `0xA0` (`[0] EXPLICIT`); the serial number, `0x02`; the signature algorithm, `0x30`; the
   issuer, `0x30`; and the validity, `0x30`. The next element is the subject, `0x30`. Each element passed over is
   checked by its header alone: its identifier octet MUST be exactly the one given, and its length MUST be
   definite, in its shortest form, and within the `TBSCertificate`. What those fields hold, and whatever follows
   the subject, is not read. A `TBSCertificate` that cannot be walked this far gives `peer.svc = ""`.
2. **The subject's shape.** The subject MUST be a well-formed DER `Name`, or `peer.svc` is `""`. Its contents are
   only RDNs, each a non-empty `SET` (`0x31`); an RDN's contents are only attributes, each a `SEQUENCE` (`0x30`);
   and an attribute's contents are exactly an `OBJECT IDENTIFIER` (`0x06`) and one value element, of any
   identifier. Every one of these headers, the subject's own included, MUST have a definite length in its shortest
   form (X.690's distinguished encoding) that stays within its parent. A value's identifier may be in the
   high-tag-number form, whose tag-number octets run up to and including the first with its top bit clear. These
   headers are the only ones checked: nothing inside a value is walked, so what another attribute's value holds,
   however it is encoded, is never looked at.
3. **Counting.** An attribute is a common name exactly when its `OBJECT IDENTIFIER`'s contents octets are
   `55 04 03` (2.5.4.3). Those contents are not otherwise checked: any other contents, malformed ones and other
   spellings of 2.5.4.3 included, make some other attribute. The common names are counted across every RDN, each
   value of a multi-valued RDN on its own, so `CN=a+CN=a` and `CN=a,CN=a` are two. A value of any type counts.
   Unless there is exactly one, `peer.svc` is `""`.
4. **The value.** That one value's identifier octet MUST be exactly `0x0C` (UTF8String) or `0x13`
   (PrintableString), and its contents well formed for that type: a UTF8String's are UTF-8 (RFC 3629), and a
   PrintableString's are only X.680's printable characters (letters, digits, space and `'()+,-./:=?`). Any other
   identifier gives `peer.svc = ""`, a constructed form such as `0x2C` and a high-tag-number form included, as do
   TeletexString, UniversalString, BMPString, IA5String and GeneralString. So does a value not well formed for its
   type. UTF8String and PrintableString are the two encodings of a DirectoryString that RFC 5280 requires
   conforming CAs to use (§4.1.2.6 for the subject, as §4.1.2.4 for the issuer), so a receiver needs no decoding
   of its own for the others, which survive only for older names. The receiver deliberately declines
   §4.1.2.6(c)'s SHOULD, that certificate users be prepared to receive TeletexString, BMPString and
   UniversalString: here those name no service.

A TLS stack may itself refuse, at the handshake, a certificate these steps would refuse. An implementation whose
stack does so also fails closed, consistently with this rule: no request then comes with a client certificate the
TLS layer verified.

`peer.svc` is the value's text as it is, compared with the last signer's `svc` exactly, with no case folding or
other normalisation.

A certificate is issued per service, not per instance, which is why `peer.inst` comes from the connection and not
from the certificate.

A partner also binds each session to the peer that opened it: the certificate issuer's distinguished name and the
service the certificate names ([sessions.md](sessions.md#over-http)). The issuer is
compared as text, as an RFC 4514 string, so issuers are told apart by name, not by the CA's key. Only the partner
that recorded it compares it, so two implementations need not write it byte for byte alike, but one partner MUST write
it the same way every time. A certificate whose issuer name is empty, or that names no single service, opens no
session and matches none.

The caller authenticates the receiver the usual way: it checks the server's certificate against the host it
connects to (TLS hostname verification, RFC 9110 §4.3.4). That is why a response is checked with no peer (below).

**Who attests.** In either [mode](#modes-and-refusals), a service attests a response only when the request's chain
passed the live order, 0 to 12, at that service, as for a request at the receiver above: its own pinned material,
`receiver` as a request at the receiver supplies it, the request's proof and blocks, and the peer when there is one.
This holds whether or not the service refuses requests that fail: one that does not enforce MUST still run the live
order before it attests, and a failure there withholds the attestation. A request whose blocks fail check 9a is not
served at all, at a service that runs the live order only to attest as at any other: there it is answered
`400 {"reason":"EXTENSION_MISMATCH"}` ([above](#http-requests-and-responses)). A response stamp is shaped like a
request stamp, so attesting a chain nobody checked would let anyone have this service sign a hand-over it never made:
on a forged chain the response stamp's `rid`, `sess` and `rcv` are the forger's choice, and its `prev` links it after
any stamp whose `sig` the forger holds. So a service
with nothing to verify with never attests, and an origin, which starts each request tree afresh, never attests. Nor
is a refusal the service writes in place of the handler's answer attested, or a request that failed in audit mode; a
handler's own answer is, a refusal it makes itself included, such as `INFLUENCE_DENIED` or `INTENT_DENIED`. Where a
service confirms its operation a second time, it attests only an answer whose handler it confirmed
([The receiver's operation](#http-requests-and-responses)). A service runs the live order at most once per request,
since it spends the request's nonce key.

**A response, at the caller.** The caller checks `X-Path-Response` with `stamps` = the chain it sent then the
response stamp, `blocks` = the blocks it sent then the response's `block`, its own `allowedExtensions` and
`actsOn`, `receiver` = its own name, `receiverInRoute = false`, `proof` = the proof it sent, `nonceKey` = the
response's key from the table above, with the key value of the target it sent when the sent chain's last `rcv`
names an operation with a `key`, and no peer. In order:

1. The header is present and reads from its token ([wire.md](wire.md#http)) as an object with exactly a `block`
   that reads as a [block](wire.md#blocks) and a `stamp` (`CHAIN_MISSING`).
2. The [response binding](wire.md#bindings) of `resultHash` and the request's `rid` can be computed
   (`BINDING_MISMATCH`).
3. The live order with no peer, with `expectedBind` = that binding. The sent chain's last `rcv` is the target, or
   an operation of it, so check 4 requires the response stamp to be the target's; the route is the request's own,
   so the proof the caller sent proves it. Check 8b reads the stamp before the response stamp, the caller's own
   request stamp, against the proof the caller sent, so it holds unless the caller is at fault; the response
   stamp's own `proof` is not compared.

No peer is passed, because TLS hostname verification already authenticated the server as the target, and the
receiver check ties the stamp to it. What a response's blocks hold counts for the caller only when the whole
response verifies. A response that fails check 9c is refused, and the call fails
([the live order](#the-live-order)).

## Modes and refusals

A service that verifies requests does so in one of two modes. Nothing else is a mode.

| Mode | On a result other than `OK` |
|---|---|
| `enforce` | The service refuses the request with the result's code. |
| `audit` | The service runs every check, refuses nothing and reports the result: the request is served, but not as verified. Its chain is not taken as having passed the live order here, so its response is not attested and no boundary stamp is signed over it. What an extension does with such a request is the extension's to say ([influence.md](influence.md#what-the-rules-read), for one). |

A service that cannot tell which mode it is in MUST enforce, so that a mistake in its configuration fails closed.

**Reporting the result.** In either mode a service MAY send its responder an [event](wire.md#events) for each
result other than `OK`, with `audit: true` in audit mode. An audit event is never
[attributable](wire.md#the-event), so a responder learns from it but does not act on it. Over MCP, an audit-mode
server also puts `"audit": true` in the verdict of the call's `paztport/verdict` ([wire.md](wire.md#mcp)), and a
client does not read that as a refusal ([the verdict rule](#the-mcp-server-and-client)).

**The one exception.** Over HTTP a service never serves a request whose blocks fail check 9a, so in audit mode
such a request is answered `400 {"reason":"EXTENSION_MISMATCH"}`, whichever check failed first
([HTTP requests](#http-requests-and-responses) has the rule). Checks 9b and 9c follow the mode like any other check.
What a request served in audit mode after a failure is handed is in [the live order](#the-live-order). Over MCP
there is no exception: an audit-mode server runs every call and notes its verdict, whatever the code, and a call
whose blocks did not pass check 9a runs with nothing handed on to its extensions.

**Attestation.** Neither mode changes who attests ([Who attests](#http-requests-and-responses); over MCP,
[the server decision](sessions.md#the-server-decision)). A response is attested only when the
request passed the live order at that service. So in audit mode a request that failed is served, but its response
is not attested. A service that attests but does not verify requests under a mode still runs the live order, once
per request, before it attests; a failure there only withholds the attestation, except that a request whose blocks
fail check 9a is answered `400` ([HTTP requests](#http-requests-and-responses)).

**Outside the modes.** How a deployment turns Paztport off on a hop is not part of the protocol. A hop that is off
verifies no chain, and attests and reports nothing. It is a service that verifies no requests under a mode, so it
still extends the chains it receives, and never serves a request whose blocks fail check 9a
([HTTP requests](#http-requests-and-responses)). Its responses are unattested, so turning a hop off never vouches
for anything. It cannot be an egress ([sessions.md](sessions.md#between-organisations)).

**What a refusal carries.** A refusal is for the caller, so it can decide what to do next. Attribution is for the
operator and the responder, and travels only in the service's own logs and in signed events. So a refusal MUST
carry `reason`, the code, and MUST NOT carry attribution (`suspectSvc`, `suspectInst`) or any other member. The
suspect is usually the caller itself, and telling it would tip it off before the responder acts. A refusal has no
`rid` either, since the caller already holds it. This holds in a mesh and at the boundary alike.

| Transport | A refusal |
|---|---|
| HTTP | Status `403` for a refusal by verification, the codes of checks 8b and 9a to 9c included; or `400` with `EXTENSION_MISMATCH` for a request whose blocks fail check 9a where verification has not refused it first ([HTTP requests](#http-requests-and-responses)); or, for a code an extension gives, the status its extension gives it. In each case with `Content-Type: application/json`, which MUST carry no parameters, and the body `{"reason":"<code>"}`, sent as UTF-8: one JSON object whose only member is `reason`, a string, written with no whitespace, so that every implementation sends the same bytes for the same code. A reader MUST ignore any media-type parameter, `charset` included, and read the body as its [wire bytes](wire.md#reading), which are UTF-8 as [RFC 8259](https://www.rfc-editor.org/rfc/rfc8259#section-8.1) §8.1 requires of JSON exchanged between systems; the `application/json` registration defines no `charset` parameter (§11). A body that does not read, or has any member but `reason`, gives no reason. The handshake endpoint's own errors, `400 {"error":"<code>"}` ([sessions.md](sessions.md#over-http)), answer a handshake, not a call, and are not refusals. |
| MCP ([profile](README.md#the-mcp-profile)) | A result with `isError: true` and `_meta["paztport/verdict"]` the token of `{ "reason": "<code>" }` ([wire.md](wire.md#mcp)). An audit verdict adds `"audit": true`, and is not a refusal: the tool ran. |

## Offline verification

A record set, such as a client's evidence file, can be verified again later with no clock to be fresh against.
The offline verifier runs the live checks in the live order, with these differences:

| # | Offline |
|---|---|
| 0 | Not run against a clock. Keyring and root lifetimes are judged per record instead, at the record's own signed time, as each kind below says: a root or keyring counts only for a record no later than its `notAfter`. Against pinned keyrings and roots, one counts for a record when the time recorded with its last stamp is at most its `notAfter`; a record for which no keyring, or no root, counts is `POLICY_EXPIRED`, and one with no recorded time is left to check 7, every keyring and root counting for it until then. The kinds below that judge a root's or keyring's window themselves pass theirs with no window, so for them check 0 refuses nothing and their own checks and codes stand. |
| 2, 3 | With `signers`, for a chain that never leaves one process (a local step, [MCP profile](README.md#the-mcp-profile)): the origin MUST report the expected instance (`BAD_ORIGIN`), and each stamp MUST be by the expected service and instance (`BAD_SIGNATURE`). |
| 5 | Every stamp carries the `rid` the record files it under, which defaults to the origin's (`RID_MISMATCH`). |
| 7 | In place of freshness: the last stamp's `ts` equals the time recorded with it (a record with no recorded time fails), and when the run's records give start times, the origin's `ts` is one of them (`TIME_MISMATCH`). The last stamp is at most `RUN_MAX_AGE_MS` after the origin and the origin at most `CALL_MAX_AGE_MS` after the last stamp (`EXPIRED`), with the limits the live verifier used, each its default unless the deployment set it. Then the origin binds the run's recorded prompt (`PROMPT_MISMATCH`); a run with no prompt, or a disputed one, fails. |
| 8b | Runs as it does live, on the proof recorded with the chain. A chain recorded with no proof is one that received none. |
| 9 | Check 9a runs, and check 9b when the offline verifier is given an `allowedExtensions` of its own; 9b is not offered for a recorded local step, whose blocks are the client's own. Check 9c is live only: a recorded call or response was checked against `actsOn` live, which a record does not hold. An offline verifier that acts on an extension also applies that extension's reading of the items in the recorded blocks, as that extension says ([Reason codes](#reason-codes)); a core-only offline verifier reads no item, and a recorded local step's check always applies the reading of `influence`, on which the MCP profile's local steps act. The extension's reading runs once the offline order gives `OK`, before a recorded call is held to its session's limits, so a call past them that holds an item that does not read gets the extension's code, not `OUTSIDE_SESSION`. For a recorded local step it runs after the chain check, whether or not the step's route is proven, and before the step's `POLICY_EXPIRED` check. |
| 10 | There is no peer offline. |
| 11 | The nonce key has not been spent anywhere in the record set (`REPLAY`). A live cache that forgets after its window can't show that. |

A record carries the token of its chain's blocks beside the chain, and a recorded local step's stamp commits to its
block like any other stamp.

Each kind of record is checked this way:

- **A recorded call**: the server-side call check above, with the offline chain verifier, the age limits and the time
  the calling hop recorded stamping it. Its keyring and root are the client keyring and root of the recorded request
  of the session it was made in, with no window of their own, since the session's limits judge them. The client policy
  key signed their text, so a key there that cannot be used can stand in a signed request: it is kept and verifies
  nothing, so a stamp under it is `BAD_SIGNATURE`, and a root that does not decode proves no route. A malformed key
  is another matter: the request that holds one does not read ([sessions.md](sessions.md#recorded-handshakes)), so
  the session it opened is not attested, and a call made in it has no result here, as in any session that is not
  attested. A chain that verifies but names a different call id from the record's is `RID_MISMATCH`. The call counts
  in its session only up to the session's limits, judged at the last stamp's `ts` (see the handshake below). A call
  that otherwise verifies, in a session
  whose recorded handshake is attested, but whose last stamp's `ts` is past one of the session's limits
  ([sessions.md](sessions.md#recorded-handshakes)), is `OUTSIDE_SESSION`.
- **A recorded response**: the client-side response check, with the live chain verifier at the time the client
  recorded verifying it, and one nonce cache that never forgets across the record set. Its `receiver` is the
  recorded call's verified last signer, the client that made the call. Check 0 runs at that time, with the
  `policyNotAfter` the client used: the earliest `notAfter` of the server's root and, in the entry-key form, its
  keyring. So a response recorded after the server's material expired is `POLICY_EXPIRED`. Those windows count only
  once the signatures covering them verify, whatever the time: the reply against the pin, and the server's root and,
  in the entry-key form, its keyring under the server's policy key. A reply without them gives no `policyNotAfter`,
  and a response relying on it fails check 0 (`POLICY_EXPIRED`). Of the extension checks it runs 9a, and 9b when
  the checker is given an `allowedExtensions`, but not 9c, as for a recorded call: the response was checked against
  the caller's `actsOn` live, which the record does not hold.
- **A recorded local step** ([MCP profile](README.md#the-mcp-profile)): first, the step binds its call and
  decision: the `decision` token MUST read as a [decision](wire.md#bindings), and its `callId` MUST be the
  step's; a decision that does not read, or one for another call, is `BINDING_MISMATCH`, as is a binding that
  differs from the one the stamp signed. Then the offline chain verifier with `signers`
  (the origin service then the client hop, both on the client's one instance), `sess = ""`, the client's root and
  keyring, the age limits, and `nonceKey = JCS([rid, callId, "local"])`; its check 8b holds the step's stamp to
  the proof recorded for the step, `""` where none is (`PROOF_MISMATCH`). Then, whether or not the chain proved the
  step's route, the reading of `influence` (row 9 above) of the items in the step's blocks: an item under `influence`
  that does not read is `INFLUENCE_MISMATCH` ([influence.md](influence.md#entries)). Then, at the step's `ts`, the
  client's root and keyring are no later than their `notAfter` (`POLICY_EXPIRED`). Then the route verdict
  the client recorded for the step MUST be what its chain proves (`PROOF_MISMATCH`); the recorded proof needs no
  second comparison, since check 8b held the stamp to it, and a step whose route is not listed, yet is recorded with
  a proof, failed there, its stamp holding `""`. Then the `rulesHash` the step signed
  MUST be the client's (`RULES_MISMATCH`); and the decision it signed MUST be the one re-derived from those signed
  rules (`VERDICT_MISMATCH`). A client's gate never takes a local step on an origin outside those limits: it refuses it
  `EXPIRED`, unsigned, as it refuses one taken under an expired root or keyring.
- **A recorded handshake**: attested only when the request and the reply read from their tokens
  ([sessions.md](sessions.md#recorded-handshakes)), the reply is attested and verifies
  against the pin, both roots verify against their sides' policy keys, and the client keyring's signature verifies.
  It is judged at the time of each call that relies on it: a root or keyring, on either side, counts only up to its
  `notAfter`, as the reply certificate does
  ([sessions.md](sessions.md#recorded-handshakes)). A response relies on it too, but is
  limited only by the server's root window and, in the entry-key form, the server keyring's, once the signatures
  covering them verify; the client's windows and the certificate do not limit it.

Each of these times is one the client signed (the last stamp's `ts`, which must equal the time recorded with it),
or for a response one the freshness window ties to the server's signed stamps. A verifier relies on them as it
relies on every recorded time. No edit to a record moves a `notAfter`, because the policy key's signature covers it.

## Reason codes

| Code | Given by | Meaning |
|---|---|---|
| `OK` | live, offline | Every check held. |
| `CHAIN_MISSING` | live, offline | No chain, or one that does not read, or a malformed transport field around it, a response attestation that does not read included. |
| `BAD_ORIGIN` | live, offline | The origin is not an allowed origin (or, offline, not the expected instance). |
| `BAD_SIGNATURE` | live, offline | A service has no key in a current keyring, or a signature verifies under none of its keys: a wrong key, or one that cannot be used ([wire.md](wire.md#suites)). |
| `BROKEN_LINK` | live, offline | A `prev` does not match: the origin's is not `""`, or a later stamp's is not the hash of the `sig` of the stamp before it. |
| `EXPIRED` | live, offline, client local | Outside the freshness window, or offline, outside the age limits. Client local: the local gate's refusal of a step on an origin outside the age limits. |
| `RID_MISMATCH` | live, offline | The stamps don't share the `rid`, or name another request. |
| `BINDING_MISMATCH` | live, offline | A `rcv` names the wrong hop, or the binding does not match what was received. |
| `PROOF_MISMATCH` | live, offline | The proof is not the one its stamp signed for: the `proof` of the stamp whose `rcv` ends the route is not the commitment of the proof received, or is not `""` when none was. Offline, also a recorded local step ([MCP profile](README.md#the-mcp-profile)) whose recorded route verdict disagrees with what its chain proves. |
| `REPLAY` | live, offline | The nonce key was seen before. |
| `PATH_NOT_ALLOWED` | live, offline, client local | The route is not proven against a current pinned root. Also the local gate's verdict for a tool its route list doesn't have. |
| `SESSION_UNKNOWN` | live, offline | A stamp names another session. Over HTTP, also a call whose `X-Path-Session` names no live session opened by the sending peer. |
| `EXTENSION_MISMATCH` | live, offline | The blocks do not read, are not one per stamp, or one does not match its stamp's `ext`. |
| `EXTENSION_NOT_ALLOWED` | live, offline | A block holds, in `items` or `requires`, an extension name the verifier's `allowedExtensions` does not hold. |
| `EXTENSION_REQUIRED` | live | The sender requires an extension the receiver does not act on. |
| `PEER_MISMATCH` | live | The authenticated transport peer is not the last signer. |
| `POLICY_EXPIRED` | live, offline, client local | Every keyring, or every root, the verifier relies on has expired. Live: `now` is past `policyNotAfter`. Offline: the record's own time is past the `notAfter` of a root or keyring it relies on, or for pinned keyrings and roots, of every keyring or every root. Names no one. Client local: the local gate's refusal of a step under an expired root or keyring. |
| `TIME_MISMATCH` | offline only | A stamp's time is not the one recorded with it, or no time is recorded. |
| `PROMPT_MISMATCH` | offline only | The origin does not bind the run's recorded prompt. |
| `OUTSIDE_SESSION` | offline only | A recorded call that otherwise verifies, in a session whose recorded handshake is attested, but whose last stamp's `ts` is past one of the session's limits ([recorded handshakes](sessions.md#recorded-handshakes)). |
| `RULES_MISMATCH` | offline only | A recorded local step ([MCP profile](README.md#the-mcp-profile)) whose signed `rulesHash` is not the client's. |
| `VERDICT_MISMATCH` | offline only | A recorded local step ([MCP profile](README.md#the-mcp-profile)) whose decision, re-derived from the signed rules, differs from the one it signed. |
| `CLIENT_PATH_NOT_ALLOWED` | server decision | An MCP server's name ([MCP profile](README.md#the-mcp-profile)) for `PATH_NOT_ALLOWED` against the client's policy. |
| `UNSAFE_SESSION` | server decision | The tool is disabled in an unsafe session, or the call would write a trusted record there ([influence.md](influence.md#over-mcp)). |
| `INFLUENCE_MISMATCH` | extension, live and offline | Its extension refused an item on a request's block that does not read ([influence.md](influence.md#entries)). |
| `INFLUENCE_DENIED` | extension | Its extension refused a public write, at a service or in the client's local gate: [the every-stamp rule](influence.md#the-every-stamp-rule) or [the owner-aware rule](influence.md#the-owner-aware-rule). At an MCP server also a write into its trusted records: [the trusted-records rule](influence.md#over-mcp). |
| `INTENT_MISMATCH` | extension, live | Its extension refused the items handed over under it, which do not read, or, at a partner, any item under it ([intent.md](intent.md#the-receivers-part)). |
| `INTENT_MISSING` | extension | Its extension refused a request that lacks, in a verified hand-over, a fact the handler requires ([intent.md](intent.md#the-receivers-part), [a request that did not verify](intent.md#a-request-that-did-not-verify)). |
| `INTENT_DENIED` | extension | The receiving application compared its request with the facts of its extension and refused ([intent.md](intent.md#the-receivers-part)). |
| `SCOPE_DENIED` | client local ([MCP profile](README.md#the-mcp-profile)) | The local gate: a path or program outside the signed rules. |
| `UNCHECKABLE` | client local ([MCP profile](README.md#the-mcp-profile)) | The local gate could not tell what the call would touch. |

"Live" codes come from a live verifier, and "server decision" codes from a server's decision on a call; both
are valid verdicts for a server to send. "Extension" codes are given by an extension's own rules, outside the live
order, wherever that extension runs; a server may send one as a verdict. "Offline only" codes are never sent live,
and a client MUST NOT accept them as a server's verdict. "Client local" codes come from the client's own gate for its
local tools. A server has no reason to send them, but the client's verdict check keeps them, since they are not
offline-only ([the verdict rule](#the-mcp-server-and-client)).

## Receiving an event

A responder checks each body sent to it as an [event](wire.md#events), with these inputs, all from its own
configuration, never from the event:

| Input | Meaning |
|---|---|
| `allowedSigners` | The services that may send it events. |
| `keyrings` | One or more keyrings: service name to public key, a [key text](wire.md#suites). A key is looked up by own name only, as for the live order. |
| `now` | The responder's clock, in ms since the Unix epoch. |
| `seen` | The ids it has accepted, each with the `now` it was accepted at. |

It runs these checks in this order, and the first that fails is the refusal. A refused event takes no decision
and changes nothing, `seen` included.

| # | Check | Refusal |
|---|---|---|
| 1 | The body is the JCS bytes of an object whose `signer`, `payload` and `sig` are strings and which has no other member, read as [wire bytes](wire.md#reading) ([the envelope](wire.md#the-envelope)). | `MALFORMED_ENVELOPE` |
| 2 | `signer` is in `allowedSigners`. | `SIGNER_NOT_ALLOWED` |
| 3 | Some keyring has a key for `signer`, whether or not the responder can use it. | `UNKNOWN_SIGNER` |
| 4 | `sig` decodes as base64url, and verifies, by the key's [suite](wire.md#suites), under one of the keys they give it over the signed bytes. A key that cannot be used verifies nothing. | `BAD_SIGNATURE` |
| 5 | `payload` decodes as base64url to [an event](wire.md#the-event): the JCS bytes of an object with each of the event's members of its type and no other member, read as [wire bytes](wire.md#reading), so an overlong form, an encoded surrogate or whitespace around the object is malformed. The one exception is an absent or `null` `eventId`, which is left to check 6; an `eventId` that is present otherwise MUST be a string. | `MALFORMED_EVENT` |
| 6 | `eventId` is present, and is neither `null` nor `""`. Any other string is an id. | `NO_EVENT_ID` |
| 7 | `ts` is at most `EVENT_WINDOW_MS` from `now`, either way: \|`now` − `ts`\| ≤ `EVENT_WINDOW_MS`, computed exactly, with no overflow. | `OUTSIDE_WINDOW` |
| 8 | `eventId` is not in `seen`. It is then added, at `now`. | `REPEATED_EVENT_ID` |

Otherwise the event is accepted.

| Constant | Value | Meaning |
|---|---|---|
| `EVENT_WINDOW_MS` | `30000` (30 s) | How far an event's `ts` may be from `now`, either way. |
| `EVENT_ID_TTL_MS` | `60000` (60 s) | How long `seen` keeps an id after accepting it. It MUST be at least 2 × `EVENT_WINDOW_MS`. |

Why this order:

- **The allow-list before the keyrings.** A name not on it is the sender's own text, so it is never looked up.
  A responder that logs a refusal names the signer only once check 2 has passed, when it is a name from its own
  configuration.
- **The signature before the payload is read.** Nothing past the envelope is read until an allowed key has
  signed it, so a malformed event can only come from an allowed signer.
- **`seen` last.** An id is added only when every other check has held, so a forged, stale or malformed body
  cannot spend an id the real signer will use.
- **Twice the window.** An event's `ts` is acceptable from `ts − EVENT_WINDOW_MS` to `ts + EVENT_WINDOW_MS`, so
  an id kept for 2 × `EVENT_WINDOW_MS` after it was accepted is still in `seen` for as long as a replay of it is
  fresh. Once it is forgotten, a replay is `OUTSIDE_WINDOW`.

`seen` is one per responder, across all its signers, and keyed by `eventId` alone. A refusal's name is for the
responder's own log; the sender is told only that the event was refused
([Carrying an event](wire.md#carrying-an-event)).

| Refusal | Meaning |
|---|---|
| `MALFORMED_ENVELOPE` | The body is not an envelope. |
| `SIGNER_NOT_ALLOWED` | The signer is not one the responder takes events from. |
| `UNKNOWN_SIGNER` | The signer is allowed, but no keyring has a key for it. |
| `BAD_SIGNATURE` | The signature does not decode, or does not verify: a signer whose only keys cannot be used gets this, not `UNKNOWN_SIGNER`. |
| `MALFORMED_EVENT` | The signed payload is not an event. |
| `NO_EVENT_ID` | The event has no id. |
| `OUTSIDE_WINDOW` | The event's `ts` is more than `EVENT_WINDOW_MS` from `now`. |
| `REPEATED_EVENT_ID` | The responder has already accepted an event with this id. |

`events.json` pins these in `verify`:

- **Accepted:** an event, an audit event, and an `eventId` of a single space.
- **The window:** `ts` at `EVENT_WINDOW_MS` from `now` and 1 ms past it, on both sides, and 2^53 − 1, which is a
  protocol integer but outside the window.
- **`seen`:** a replay (`uses` = 2), a new payload under a spent id, an id still in `seen` while its `ts` is
  fresh, a replay after the window, and a bad signature and a stale event that spend no id.
- **Malformed envelopes:** not JSON, empty, an array, `null`, a bare event, a missing `sig`, a `null` signer,
  a number as `signer`, `payload` or `sig`, another member, trailing text, a second value, a byte order mark and
  whitespace around the body.
- **Signers and signatures:** a signer not allowed, before its signature is looked at; an allowed signer with no
  key; a wrong signer's key, a tampered payload, a signature made without the prefix, and a `sig` that is not
  base64url.
- **Malformed payloads:** not base64url; not UTF-8, an overlong form and an encoded surrogate; a byte order
  mark; not JSON, not an object, trailing text and another member; a missing `reason`, `ts` or `audit`; `null`
  as `reason`, `suspectSvc`, `suspectInst`, `rid` or `ts`; a number as `reason`, `suspectSvc`, `suspectInst`,
  `rid`, `audit` or `eventId`; a string as `ts` or `audit`; whitespace around the payload; a `ts` with a fraction,
  written `1767225600000.0` or `1.7672256E12`; and a `ts` of 2^53, −(2^53 − 1), −2^53 and −2^63.
- **`eventId`:** missing, `null` or empty, refused.
- **The order:** a bad signature before a payload that is not base64url and before one that is not JSON; a bad
  signature before the window; a malformed event before a missing id; a missing id before the window; and the
  window before `seen`.

## Guidance for a responder

A responder acts on rejections, for example by isolating the named instance.

- **Only events it accepted, and only attributable ones.** Anyone can send a responder a body, so it acts only
  on an event that passed [Receiving an event](#receiving-an-event). A responder MUST NOT act against a suspect
  on an event that is not [attributable](wire.md#the-event); the rest of this list explains why.
- **Only attributable rejections are triggers.** `INFLUENCE_DENIED` and `UNSAFE_SESSION` are about content and
  capability, not compromise: an honest component misled by poisoned input gets them. A responder MUST NOT
  quarantine on them. It SHOULD log them. The same holds for the client-local codes, and for `POLICY_EXPIRED`,
  which is about the verifier's own configuration: every honest caller gets it once the verifier's policy
  expires, so it is never attributable, and the policy owner, not the responder, is the one to act.
  `EXTENSION_NOT_ALLOWED` and `EXTENSION_REQUIRED` are never attributable either: they report configuration,
  and two honest services can hold different settings. An extension's own refusal names no one either:
  `INFLUENCE_DENIED` because it refuses a sound chain for what shaped it, as above, and `INFLUENCE_MISMATCH`, an
  item that does not read, because its sender may be a hop that passed a block along and could not have read the
  item. `EXTENSION_MISMATCH`, which reports a block that does not match its stamp, is attributable, as is
  `PROOF_MISMATCH`, which reports a proof that does not match its stamp.
- **Act only on a named suspect.** A result with empty suspect fields names no one, by design: acting on it
  would let a forged chain point at anyone.
- **Under mTLS, `suspectInst` is the transport peer's address.** The responder resolves it to an instance on
  its own network; the address is the transport's evidence, not the chain's.
- **Keep the instance check.** A certificate is issued per service, so the peer proves the service, not the
  instance; and without a peer, `suspectInst` is the signer's own claim. Before acting, a responder MUST check
  that the instance it resolved runs the service named in `suspectSvc`.
