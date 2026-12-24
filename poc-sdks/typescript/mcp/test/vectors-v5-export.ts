// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Builds spec/vectors/v5.json, the version 5 conformance vectors, as a pure function of fixed seeds; run with
// `--write` from poc-sdks/typescript to write the file. Every reason, suspect, status, outcome and verdict, and
// whether each object reads, verifies or is attested, is written here by hand, from the spec; every case is checked
// against the library first, and the export throws on any mismatch, so it records no answer the library does not
// give. The library computes the values those answers rest on: the keys, hashes, bindings, commitments, session ids,
// signed bytes and signatures, and each `current`; where it computes an answer itself, as for a recorded handshake or
// call, the answer is held to a table written here by hand. The other SDKs' replays compute those values again, in
// the sections they replay, and hold them to the file.

import { createPrivateKey, createPublicKey } from "node:crypto";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isDeepStrictEqual } from "node:util";
import {
  CALL_MAX_AGE_MS, NONCE_TTL_MS, NonceCache, RUN_MAX_AGE_MS, SALT_BYTES, bindLocalTool, buildTree, bindPrompt, bindResponse, bindResult,
  canonicalize, concat, decode, encode, keyPairMatches, keyringSigningBytes, leafHash, localReceiver, nodeHash,
  printFile, readKeyringFile, readReplyCertFile, readRootFile,
  provesPath, routeOf, sha256, signKeyring, signStamp, signingBytes, localStepBind,
  ED25519, commitProof, isKeyText, isUsablePublicKey, opensSession, prevOf, sessionReplySigningBytes, suiteOf,
  writeToken,
  utf8, verifyChainOffline, verifyChain, verifyKeyring, signReplyCert, replyCertSigningBytes, verifyReplyCert,
  checkSessionReply, readProof, readSessionRequest, deriveSessionId, encodeProof, isCurrent, isNotAfter,
  pinnedNotAfter, signRenewedRoot, rootSigningBytes, sessionStatus, signRoot, verifyRoot,
  callInSession, newRecordSet, parseLocalRules, recordedSession, rulesHash, stampLocalStep, verifyRecordedLocalStep,
  blockOf, callsAfter, commitBlock, extensionSettings, isAttestedSession, nonceKey, readBlocks, writeWire,
  INFLUENCE, decideVerifiedCall, entryOf, labelOf, publicWriteRefused, readRequestInfluence, readSessionReply,
  recordedCallReason, requirement, responseEntries, verifyResponse,
} from "@paztport/core";
import type {
  ChainVerification, InfluenceFact, JsonValue, LocalRules, LocalVerdict, MerkleProof, Peer, ReasonCode, ReplyCert,
  ReplyCheck, Resolved, SessionReply, SessionRequest, SignedKeyring, SignedRoot, Stamp, StampItems,
} from "@paztport/core";
import { InvalidParams, bindMcpCall, mcpReceiver, readSessionParams, sessionReplyToken } from "../src/index.ts";
import { rawSign as rawSignature } from "../../core/test/helpers/raw-sign.ts";

const VECTORS_JSON = new URL("../../../spec/vectors/v5.json", import.meta.url);

const KEY_NAMES = ["session", "pi", "mcp-entry", "github-tools", "gateway", "orders", "client-policy", "server-policy", "orders-next"] as const;
type KeyName = (typeof KEY_NAMES)[number];
const PKCS8_ED25519_PREFIX = "302e020100300506032b657004220420";
/** The keyring and root cases' fixed notAfter: 2027-01-01, as the Java tests use. */
const POLICY_NOT_AFTER = 1_798_761_600_000;
/** The keyring and root case whose `file` writes its notAfter `1798761600000.0`, the integer its signature is over. */
const FRACTION_CASE = "notAfter written 1798761600000.0";
/** The name of the session request, session reply and keyring cases that name a service by something that is not a route node. */
const NOT_A_NODE_CASE = "a keyring name that is not a route node";
const DEPTH = 8;
/** The verify case whose last stamp's ts is −2^63, which the file writes exactly (see vectorsText). */
const TS_MIN_CASE = "stamp ts of -2^63";
const TS_MIN_TEXT = "-9223372036854775808";
/** The verify case whose blocks token does not read: it carries that token, and `blocks` null (see checkTokens). */
const UNREADABLE_BLOCKS_CASE = "a blocks token that does not read";
/** The verify case whose blocks token is the JCS of null, beside `blocks` null. */
const NULL_BLOCKS_CASE = "a blocks token holding null, every ext empty";
/** The verify case whose blocks read as JSON, but whose second element is no block. */
const EXTRA_MEMBER_CASE = "a block with a member blocks do not have";
/** The verify and responseAttestation cases whose call id holds a noncharacter. */
const NONCHARACTER_CASE = "a call id holding a noncharacter";
/** The influence.request cases whose hop's block only requires influence, as the verifier hands it on. */
const PASS_ALONG = "a pass-along block (as the hand-over gives it: items null)";
const PASS_ALONG_WRITE = `${PASS_ALONG}, a write`;
/** The influence.trustedWrite case the owner-aware rule would allow as a public write. */
const TRUSTED_WRITE_OWN_DATA = "untrusted content and the destination owner's own private data";
/** The influence.trustedWrite case with nothing handed on, which a public write's rules would allow. */
const TRUSTED_WRITE_NO_STAMPS = "no stamps";
/** The influence.trustedWrite case only the classes the server served refuse. */
const TRUSTED_WRITE_SERVED = "a third-party class served that the client did not record";
/** The recordedLocalStep cases whose hop's block is the empty block, its origin's holding a private entry. */
const PRIVATE_ORIGIN_EMPTY_HOP = "a write into a public folder, a private entry in the origin's block and the hop's block empty";
/** The responseAttestation case whose token writes the attestation's members out of JCS order (see checkTokens). */
const UNSORTED_ATTESTATION_CASE = "an attestation whose members are not in JCS order";
/** The verify case whose proof token writes the proof's members out of JCS order, and the one whose token is not base64url. */
const UNSORTED_PROOF_CASE = "a proof token whose members are not in JCS order";
const NOT_BASE64URL_PROOF_CASE = "a proof token that is not base64url";
/** A suite name no implementation builds: a key under it is well formed and verifies nothing. */
const UNBUILT_SUITE = "mldsa44";

const ABOUT =
  "Paztport version 5 conformance vectors. Every case carries all of its inputs; keys and policies are named and defined in this file. " +
  `Each key is in the suite ${ED25519}: its private key is the PKCS#8 DER ${PKCS8_ED25519_PREFIX} || seed, where seed = SHA-256(utf8("paztport-v3-vector-key:" + name)), ` +
  `and its public key is the SPKI DER export; each is written as its key text, ${ED25519}. then the base64url of those bytes. ` +
  "otherKeys holds, by name, key texts that are not this file's keys: some well formed and unusable, in a suite no " +
  `implementation builds (${UNBUILT_SUITE}) or in ${ED25519} with bytes that are not a key, and two malformed, each a key with no suite; a case that ` +
  "names a key takes it from keys, as its pub, or from otherKeys. Where an otherKeys text holds a vector key's own bytes " +
  "under another suite name, a case checked under it carries that vector key's Ed25519 signature, and the cases are of two kinds: " +
  "one signed over the bytes that name the other suite, which an implementation that tried the bytes as an Ed25519 key " +
  "under the key's own suite line would verify, and one, whose name ends \"signed as ed25519\" or says its object is the " +
  `signed or genuine one, over the bytes that name ${ED25519}, which an implementation that dropped the key's suite name, ` +
  "or compared keys as bytes, would. Each fails such an implementation. " +
  "keyText gives, for each text, whether it is well formed, and for one that is, its suite and whether an " +
  `implementation that builds only ${ED25519} can use it as a public key; prev gives, for a stamp's sig, the prev of the stamp after it. ` +
  "signingBytes gives each stamp's signed bytes under a key of the suite `suite`. " +
  `Each policy is a Merkle tree of depth ${DEPTH} whose routes fill the first leaves in the order its routes list them. ` +
  'Its rootId is "v" + the first 12 hex digits of SHA-256(utf8(its routes joined by newline)), ' +
  `each route's leaf salt is the first ${SALT_BYTES} bytes of SHA-256(utf8("paztport-v3-vector-salt:" + route)), ` +
  'and the leaf hash in each slot i after the routes, up to 2^depth − 1, is SHA-256(utf8("paztport-v3-vector-pad:" + rootId + ":" + i)), ' +
  "taken as it is, not hashed as a leaf; mesh-second, below, derives its rootId and salts with a seed as well. " +
  'A handshake nonce labelled l is the first 16 bytes of SHA-256(utf8("paztport-v3-vector-nonce:" + l)), base64url: ' +
  "every request's nonce is labelled client, and every reply's server. " +
  "The v3 in these seed strings is historical: version 3's vectors used them, " +
  "and keeping them keeps every key and policy unchanged. " +
  "This placement and rootId derivation are for the vectors only; real builds use random slots and a random rootId. " +
  "Ed25519 is deterministic, so the file is reproduced byte for byte. " +
  "The core sections use a made-up extension, example, name influence only as an opaque second name, " +
  "and need no extension's rules. " +
  "recordedLocalStep, responseAttestation, sessionParams, sessionResult, bindMcpCall and bindResult belong to " +
  "the MCP profile. Of these only recordedLocalStep needs the influence extension's rules, since the client's " +
  "local gate decides by them: a step's blocks carry influence entries, which the verifier reads " +
  "(INFLUENCE_MISMATCH) and under whose classes it derives the gate's verdict again, by the owner-aware rule alone, " +
  "since every stamp of a step is the client's own. Every other section that " +
  "needs them is in the top-level member influence. " +
  "blocks.read reads each token as blocks: expected is OK with the blocks read, or REFUSED; blocks.commit gives a block's JCS text and its stamp's ext. " +
  "Each verify and offline case, each call of a recordedCall case, and each recordedLocalStep case's step, " +
  "carries `blocksToken`, the token the verifier reads, null when no token was received, which is one empty " +
  "block per stamp, and `blocks`, the token's readable value. `blocks` is null where there is no token, and in " +
  `the two verify cases whose token does not read as an array: "${NULL_BLOCKS_CASE}", whose token is ` +
  `the JCS of null, and "${UNREADABLE_BLOCKS_CASE}", whose token is not canonical bytes and has no readable value. ` +
  `The verify case "${EXTRA_MEMBER_CASE}" carries its readable value, an array whose second element is no block. ` +
  "On each verify, offline, recordedCall and responseAttestation case, `actsOn` is the extensions the verifier " +
  "acts on, and `allowedExtensions` the names it carries, null for unset, which carries any name. " +
  "A verify or offline case's expected is {reason, suspectSvc, suspectInst, handOver}: handOver is null unless the reason is OK, and then has " +
  "one member per name in actsOn, each an array of {svc, items}, one per stamp in chain order, items null where the stamp's block does not name the extension. " +
  "A verify case runs the live verifier `uses` times against one nonce cache of nonceTtlMs and expects the last result; each use is sent by `peer`, " +
  "or, in a case with `peers` in place of `peer`, by peers[i] for use i (null: no peer); in a case with `proofRoutes` beside " +
  "`proofRoute`, use i receives the proof of proofRoutes[i], and proofRoute is the last of them. " +
  "A verify or offline case with `proofToken` received that token in place of a policy's proof, its readable value in `proof`; " +
  `the token is its value's JCS but in the verify case "${UNSORTED_PROOF_CASE}", whose token writes the members rootId, ` +
  `dirs, leafSalt, siblings, and the verify case and the offline case "${NOT_BASE64URL_PROOF_CASE}", whose token holds a character base64url does not and whose proof is null. ` +
  "Where a verify, offline, responseAttestation or recordedLocalStep case has `keySpent`, it says whether the case's nonce key " +
  "is spent once the case has run. A verify case's key is its `nonceKey`: a replay asks its nonce cache for that key once, " +
  "after the last use, at the case's `now`, and keySpent is whether the cache had seen it. A responseAttestation case's key " +
  "is the JCS of [call.rid, call.callId, \"resp\"], asked of its nonce cache in the same way. An offline case's key is its " +
  "`nonceKey`, and a recordedLocalStep case's the JCS of [step.rid, step.callId, \"local\"]: keySpent is whether the record " +
  "set's spent keys hold it after the case, and `seen` never holds it in a case that states keySpent. " +
  "No case refused at check 8b spends its key. " +
  "A chain's stamps each hold `proof`: the stamp whose rcv ends the route commits to the proof the case receives unless its name says otherwise, " +
  "and an earlier stamp's is never compared. " +
  "Its policyNotAfter is the earlier of the latest notAfter of the keyrings and the latest notAfter of the roots the verifier pins (one of each: the earlier of the two), which `now` must not pass. " +
  "An offline case runs the offline verifier once: `recordedTs.last` is the recorded time of the last stamp, `rid` the record's rid, " +
  "`prompt` the run's recorded prompt, and callMaxAgeMs and runMaxAgeMs the age limits; a null recordedTs is a record with no time, and a null limit is one not configured, which is absent, never 0; there is no peer, clock or nonce TTL, and `seen` " +
  "is the set of nonce keys already spent in the record set. A policy's proof is looked up by `proofRoute` (null: no proof). " +
  "A nonce key, in `nonceKey` and `seen`, is the JCS text of its array of strings, each string written as RFC 8785 writes strings. " +
  `The verify case "${NONCHARACTER_CASE}"'s nonceKey, and the responseAttestation case of that name's ` +
  "call.callId, hold the noncharacter U+FFFF written as itself, as json.json already does, which a strict " +
  "reader refuses, so a replay reads this file's own structure with any JSON reader, and only the tokens with the " +
  "reader under test. " +
  "A sessionReply case is the client's check of `reply` at `now`, against `pin` and `serverEntry`, with the extensions it `requires` ([] when absent); " +
  "offline the same reply opened an attested session exactly when the check gives ATTESTED or EXTENSION_REQUIRED, since step 5 is live only. " +
  "A sessionRequirement case is what a client that requires the extensions `requires` may do after the handshake: `check` is the reply's check " +
  "(null for a JSON-RPC error, Method not found among them, or a timeout), `listed` the reply's extensions ([] when it did not read) and `continueWithout` its switch; " +
  "expected says whether it makes calls and the `requires` its calls carry. " +
  "A sessionStatus case is the server's status for `request` at `now`, against its own `serverRoot` and `serverKeyring` (whose notAfter is its window), " +
  "its policy key `serverPolicyKey` and the client policy keys `pinned`. " +
  "A sessionRequest case is a request as received, its bytes in `requestToken`, read by the server: " +
  "`expected` is OK for a well-formed request, MALFORMED for one it refuses " +
  "(JSON-RPC -32602, HTTP 400 INVALID_PARAMS), and NO_SESSION for one that reads and opens no session " +
  "(a JSON-RPC error other than -32601, HTTP 400 NO_SESSION). " +
  "A recordedLocalStep case is a recorded local step: its `step` (the call's `tool`, `callId` and `input`; the " +
  "gate's decision, `resolved`, `verdict`, `routeAllowed` and `rulesHash`, recorded together as `decisionToken`; " +
  "`rid`, `now`, the chain, `proofRoute`, and the blocks, unless the case's name says otherwise the origin's naming " +
  "influence with [] and the hop's holding the session's entries), checked against its `client` (`keyring` by name, " +
  "`policy`'s root, their windows `rootNotAfter` and `keyringNotAfter`, and `rules`), its `signers`, its `run` " +
  "(prompt and start times) and `seen`; expected is the reason, and the verdict the step signed when it verifies, " +
  "else null. A responseAttestation case is a response as the client receives it: `attestationToken` (its readable " +
  "value `attestation`, one block per stamp of the response chain unless the case's name says otherwise), the " +
  "`result` it answers, the `call` (`rid`, `callId`, `receiver`), the client's `actsOn` and " +
  "`allowedExtensions`, and the `server` its stamps are checked against; the client checks it once at `now`, check " +
  "9c included, and expected is the reason, RID_MISMATCH for a call whose rid is not the first stamp's, before the " +
  "chain is checked. " +
  `The attestationToken of "${UNSORTED_ATTESTATION_CASE}" writes the members chain, proof, ` +
  "blocks, resultHash, out of JCS order; every other is its value's JCS. " +
  "A sessionParams case is paztport/session's params as the server reads them (OK, or INVALID_PARAMS for " +
  "JSON-RPC -32602), and a sessionResult case its result as the client reads it (OK, or MALFORMED_REPLY); the OK " +
  'results carry the reply of the sessionReply case "entry-key form attested". ' +
  "The sections fixedInputs, deriveSessionId, bindPrompt, bindResponse, merkle, bindMcpCall and bindResult, which " +
  "follow sessionRequest, pin the primitives the cases above rely on, each with its inputs: fixedInputs are " +
  "`length` consecutive bytes from `start`, base64url, which deriveSessionId's cases name, a root signature among them " +
  "that is 63 bytes, since the session id takes the hash of a root signature of any length; the prompt and response " +
  "bindings; " +
  "merkle, a tree of its own (depth 8, rootId merkle-vector) whose leaf hashes, node, root, proofs and proof headers (the base64url of each proof's JCS bytes) are recorded as the library computes them, and whose padding hashes are recorded as given, not derived; " +
  "and the MCP profile's tools/call and result bindings, bindMcpCall and bindResult. " +
  "The member influence, last, holds: entries and labels, {name, item, reads}, whether the item reads as an entry " +
  "on a request's block or as a label on a response's; rule, the owner-aware rule's truth table {name, influence, " +
  "destinationOwner, refused}, with a null owner unknown; request, {name, stamps, served, write, destinationOwner, " +
  "expected: {reason, everyStampNames}}, what an attested MCP server that acts on influence decides from the items " +
  "handed on under influence: `stamps` holds them, one {svc, items} per stamp, items null where the block does not " +
  "name influence (a pass-along block and an origin's among them), `served` is the classes the server served in the session and " +
  "`write` whether the call writes to a public destination; `stamps` [] is nothing handed on (influence.md, What " +
  "the rules read), where the every-stamp rule has no stamp to read and does not refuse, and everyStampNames is " +
  "recorded true; an item that does not read as an entry is INFLUENCE_MISMATCH before any rule, and everyStampNames " +
  "is then null; trustedWrite, {name, stamps, served, publicWrite, destinationOwner, expected: {reason}}, what such " +
  "a server decides for a verified call that writes into its trusted records, by the trusted-records rule over the " +
  "same stamps and served classes, and by the public write's rules too where `publicWrite` is true; with `stamps` [] " +
  "no chain was handed on and the record is never written; " +
  "response, {name, reason, stamps, src, resultHash, expected: {entries}}, the entries a client that " +
  "acts on influence adds for a response over MCP: the case hands the core check's result `reason` and `stamps`, what the " +
  "response's blocks hold under influence, one per stamp, both to the implementation, which takes labels only when " +
  "the reason is OK (for a result no check ran on, as in an unsafe session, `reason` is null, and `stamps` then " +
  "null); and recordedCall, in recordedCall's shape, at a verifier that acts on influence and reads the " +
  "items once the offline order gives OK, before a call is held to its session's limits. " +
  "response, trustedWrite, and the request cases whose `served` is not empty, record the MCP rule (every block of an MCP response " +
  "chain names influence; the classes an MCP server served in its session), so they are for an implementation that " +
  "acts on influence and implements the MCP profile; entries, labels, rule, recordedCall and the request cases " +
  "whose `served` is [] are the extension's alone. " +
  "A verify or offline case may pin several keyrings and roots: `keyrings` ([{keyring, notAfter}], in place of `keyring`) and `roots` ([{policy, notAfter}], which pin those policies' roots), " +
  "where `policy` then names only where the case's proof comes from; in an offline case a member without a notAfter has no window. " +
  "A case's one `keyring`, or `policy`'s root when it has no `roots`, is a single member whose window is the case's policyNotAfter in a verify case " +
  "and none in an offline case, and two `roots` naming one policy are its root and a renewal of it. " +
  "The policy mesh-second is a second tree over mesh's routes, whose rootId and salts the vectors derive from the seed `second` as well as the routes " +
  "(rootId = \"v\" + first 12 hex of SHA-256(utf8(routes joined by newline + newline + \"#second\")), " +
  'salt = the first 16 bytes of SHA-256(utf8("paztport-v3-vector-salt:second:" + route))); ' +
  "mesh-relabelled holds mesh's proofs with their rootId set to mesh-second's, over mesh's root. " +
  "Cases may be added; a recorded answer changes only with a protocol change.";

/** The deterministic Ed25519 key pair for a name, each as key text in the suite `ed25519`: the SPKI and the PKCS#8 DER. */
function vectorKey(name: string): { pub: string; priv: string } {
  const der = concat(Buffer.from(PKCS8_ED25519_PREFIX, "hex"), sha256(utf8("paztport-v3-vector-key:" + name)));
  const pub = createPublicKey(createPrivateKey({ key: Buffer.from(der), format: "der", type: "pkcs8" })).export({ format: "der", type: "spki" });
  const pair = { pub: `${ED25519}.${encode(pub)}`, priv: `${ED25519}.${encode(der)}` };
  if (!keyPairMatches(pair.priv, pair.pub)) {
    throw new Error(`key ${name} does not round-trip`);
  }
  return pair;
}

/** A route's leaf salt; a policy with a seed (a second tree over the same routes) salts as "<seed>:<route>". */
function salt(route: string, seed = ""): Uint8Array {
  return sha256(utf8("paztport-v3-vector-salt:" + (seed === "" ? "" : seed + ":") + route)).slice(0, SALT_BYTES);
}

type Policy = {
  routes: string[];
  depth: number;
  rootId: string;
  root: string;
  proofs: Record<string, MerkleProof>;
  /** Each proof's token, as a case that names its route receives it. */
  proofTokens: Record<string, string>;
};

/** "v" + first 12 hex of SHA-256(routes joined by newline): the vectors' fixed rootId, not how real builds label a tree. */
function deriveRootId(routes: string[], seed = ""): string {
  return "v" + Buffer.from(sha256(utf8(routes.join("\n") + (seed === "" ? "" : "\n#" + seed)))).toString("hex").slice(0, 12);
}

/** A policy tree with fixed salts and padding (the library's tree pads at random), each proof checked by the library. */
function policy(routes: string[], seed = ""): Policy {
  const rootId = deriveRootId(routes, seed);
  const level0 = routes.map((r) => leafHash(salt(r, seed), r));
  for (let i = routes.length; i < 2 ** DEPTH; i++) {
    level0.push(sha256(utf8(`paztport-v3-vector-pad:${rootId}:${i}`)));
  }
  const levels = [level0];
  while (levels[levels.length - 1]!.length > 1) {
    const below = levels[levels.length - 1]!;
    levels.push(below.flatMap((_, i) => (i % 2 === 0 ? [nodeHash(below[i]!, below[i + 1]!)] : [])));
  }
  const root = levels[levels.length - 1]![0]!;
  const library = buildTree(routes.map((path) => ({ salt: salt(path, seed), path })), DEPTH, rootId);
  const proofs: Record<string, MerkleProof> = {};
  routes.forEach((route, leaf) => {
    const siblings: string[] = [];
    let dirs = "";
    let index = leaf;
    for (let level = 0; level < DEPTH; level++) {
      const left = index % 2 === 0;
      siblings.push(encode(levels[level]![left ? index + 1 : index - 1]!));
      dirs += left ? "L" : "R";
      index = Math.floor(index / 2);
    }
    proofs[route] = { leafSalt: encode(salt(route, seed)), siblings, dirs, rootId };
    if (!provesPath(proofs[route], route, root, rootId)) {
      throw new Error(`proof for ${route} does not verify`);
    }
    // Laid out as the library lays out a tree: the same leaf, salt and directions.
    const { leafSalt, dirs: libraryDirs } = library.proofFor(route);
    check(`proof layout for ${route}`, { leafSalt, dirs: libraryDirs }, { leafSalt: proofs[route].leafSalt, dirs });
  });
  const proofTokens = Object.fromEntries(routes.map((route) => [route, writeToken(proofs[route]!)]));
  return { routes, depth: DEPTH, rootId, root: encode(root), proofs, proofTokens };
}

/** The base64url of a key text's bytes, what follows its suite's name and the dot. */
const bytesTextOf = (keyText: string): string => keyText.slice(keyText.indexOf(".") + 1);

/**
 * A vector key's own Ed25519 signature over `message` exactly as given, for what the SDK's signer does not write:
 * bytes with no suite line, bytes that name another suite, or an object its signer refuses.
 */
function rawSign(priv: string, message: Uint8Array): string {
  return encode(rawSignature(priv, message));
}

function check(what: string, got: unknown, want: unknown): void {
  if (!isDeepStrictEqual(got, want)) {
    throw new Error(`${what}: the library gives ${JSON.stringify(got)}, the vector says ${JSON.stringify(want)}`);
  }
}

/** The token a case carries for a value it says was received: the base64url of the value's JCS bytes. */
const tokenOf = (value: unknown): string => encode(utf8(canonicalize(value)));

/**
 * A verify or offline case's chain token: tokenOf the chain, except in TS_MIN_CASE, whose bytes spell its ts exactly,
 * as the readable chain does, where JCS would write −2^63 as -9223372036854776000.
 */
function chainTokenOf(name: string, chain: unknown): string {
  if (name !== TS_MIN_CASE) return tokenOf(chain);
  const jcs = `"ts":${String(-(2 ** 63))}`;
  const text = canonicalize(chain);
  if (text.split(jcs).length !== 2) throw new Error(`no ts in the chain of ${TS_MIN_CASE}`);
  return encode(utf8(text.replace(jcs, `"ts":${TS_MIN_TEXT}`)));
}

type Attestation = { blocks: unknown; chain: unknown; proof: unknown; resultHash: string };

/**
 * The token of an attestation whose members are written `chain`, `proof`, `blocks`, `resultHash`, each value as JCS
 * writes it: the order version 3's attestation was listed in, with `blocks` in `labels`' place, and not JCS order,
 * which sorts the members.
 */
function unsortedAttestationToken(att: Attestation): string {
  return encode(
    utf8(
      `{"chain":${canonicalize(att.chain)},"proof":${canonicalize(att.proof)},"blocks":${canonicalize(att.blocks)},` +
        `"resultHash":${canonicalize(att.resultHash)}}`,
    ),
  );
}

/**
 * A case's file text: printFile of its value, except where the value's notAfter is not a protocol integer (1.5, 2^53),
 * which printFile refuses, or the case is FRACTION_CASE. Then it is the value's file with notAfter printed as 0, and
 * that number's own text put in its place.
 */
function fileOf(name: unknown, value: object): string {
  const n = (value as { notAfter?: unknown }).notAfter;
  const own = name === FRACTION_CASE ? `${String(n)}.0` : n !== undefined && !isNotAfter(n) ? String(n) : undefined;
  if (own === undefined) return printFile(value as JsonValue);
  const zero = printFile({ ...value, notAfter: 0 } as JsonValue);
  if (zero.split('"notAfter": 0').length !== 2) throw new Error(`no notAfter in the file of ${String(name)}`);
  return zero.replace('"notAfter": 0', `"notAfter": ${own}`);
}

/** What `read` gives, or undefined for a file its reader refuses. */
function readOr<T>(read: () => T): T | undefined {
  try {
    return read();
  } catch {
    return undefined;
  }
}

/**
 * Every token in the vectors is tokenOf its readable sibling, `<m>Token` of `<m>` and `proofTokens` of `proofs`,
 * except the chain token TS_MIN_CASE crafts, which holds the ts exactly, the blocks token of UNREADABLE_BLOCKS_CASE,
 * which does not read, and the attestation token UNSORTED_ATTESTATION_CASE crafts, whose members are out of JCS order;
 * a blocks token is null, for none received, only beside null blocks. A local step's `decisionToken` is tokenOf its
 * `callId`, `resolved`, `verdict`, `routeAllowed` and `rulesHash` together. Every file is fileOf its readable sibling:
 * a keyring's or root's `signed`, a certificate's `cert`, and a session status case's `serverRoot` and `serverKeyring`.
 */
function checkTokens(value: unknown, path = ""): void {
  if (Array.isArray(value)) {
    value.forEach((item, i) => checkTokens(item, `${path}[${i}]`));
    return;
  }
  if (typeof value !== "object" || value === null) return;
  const o = value as Record<string, unknown>;
  for (const [k, v] of Object.entries(o)) {
    const at = `${path}.${k}`;
    if (k.endsWith("Token") && Object.hasOwn(o, k.slice(0, -5))) {
      if (o.name === TS_MIN_CASE && k === "chainToken") {
        const text = Buffer.from(decode(v as string)).toString("utf8");
        check(`${at} spells its ts exactly`, text.includes(`"ts":${TS_MIN_TEXT},`), true);
      } else if (o.name === UNREADABLE_BLOCKS_CASE && k === "blocksToken") {
        const read = readOr(() => readBlocks(v as string));
        check(`${at} does not read, beside null blocks`, [read, o.blocks], [undefined, null]);
      } else if (k === "blocksToken" && v === null) {
        check(`${at} is null, beside null blocks`, o.blocks, null);
      } else if (o.name === UNSORTED_PROOF_CASE && k === "proofToken") {
        const text = Buffer.from(decode(v as string)).toString("utf8");
        check(`${at} holds its value's members, out of JCS order`, [JSON.parse(text), text === canonicalize(o.proof)], [o.proof, false]);
      } else if (o.name === NOT_BASE64URL_PROOF_CASE && k === "proofToken") {
        check(`${at} is not base64url, beside a null proof`, [readOr(() => decode(v as string)), o.proof], [undefined, null]);
      } else if (o.name === UNSORTED_ATTESTATION_CASE && k === "attestationToken") {
        check(`${at} is the unsorted token of its value`, v, unsortedAttestationToken(o.attestation as Attestation));
        check(`${at} is not the JCS of its value`, v === tokenOf(o.attestation), false);
      } else {
        check(`${at} is the token of its value`, v, tokenOf(o[k.slice(0, -5)]));
      }
    } else if (k === "decisionToken") {
      const { callId, resolved, verdict, routeAllowed, rulesHash: hash } = o;
      const decision = { callId, resolved, verdict, routeAllowed, rulesHash: hash };
      check(`${at} is the token of its decision`, v, tokenOf(decision));
    } else if (k === "file") {
      check(`${at} is the file of its value`, v, fileOf(o.name, (o.signed ?? o.cert) as object));
    } else if (k === "serverRootFile" || k === "serverKeyringFile") {
      check(`${at} is the file of its value`, v, fileOf(o.name, o[k.slice(0, -4)] as object));
    } else if (k === "proofTokens") {
      for (const [route, t] of Object.entries(v as Record<string, string>)) {
        check(`${at}.${route} is the token of its proof`, t, tokenOf((o.proofs as Record<string, unknown>)[route]));
      }
    }
    checkTokens(v, at);
  }
}

const fixedBytes = (start: number, length: number) => Uint8Array.from({ length }, (_, i) => start + i);

/** The inputs of the sections that bind no keys: the session id, and the prompt and response bindings. */
const FIXED_INPUTS = {
  clientRootSig: { start: 1, length: 64 },
  serverRootSig: { start: 65, length: 64 },
  shortRootSig: { start: 1, length: 63 },
  clientNonce: { start: 160, length: 16 },
  serverNonce: { start: 176, length: 16 },
};
// Key texts the session id only hashes: it is the same function of them whether or not any is a key.
const SESSION_ID_KEYS = {
  clientPolicyKey: `${UNBUILT_SUITE}.AAAA`, clientKeyring: { session: `${ED25519}.AAAA`, pi: `${UNBUILT_SUITE}.AQID` },
};
const SESSION_ID_CASES = [
  { name: "both roots", clientRootSig: "clientRootSig", serverRootSig: "serverRootSig" },
  { name: "client root null", clientRootSig: null, serverRootSig: "serverRootSig" },
  { name: "server root null", clientRootSig: "clientRootSig", serverRootSig: null },
  // the id takes a root signature's hash, so one of any length has an id
  { name: "a client root signature of 63 bytes", clientRootSig: "shortRootSig", serverRootSig: "serverRootSig" },
  { name: "a server root signature of 63 bytes", clientRootSig: "clientRootSig", serverRootSig: "shortRootSig" },
] as const;
const PROMPT = "open a PR for issue #42";
const RESPONSE = { resultHash: "result-hash", callId: "call-1" };
/** The MCP profile's bindings' inputs: a result with a top-level `_meta`, which its hash leaves out, and a call. */
const RESULT = { content: [{ type: "text", text: "hi" }], isError: false, _meta: { x: 1 } };
const MCP_CALL = {
  tool: "create_pull_request", callId: "call-1", args: { title: "t", body: "b", draft: false, n: [1, 2.5] },
};

/**
 * The MCP profile's result and `tools/call` bindings (wire.md, Bindings), each stated by hand: the hash of
 * "result\n" and the result's JCS without its `_meta`, and of "tools/call\n", the tool, "\n", the call id, "\n" and the
 * arguments' JCS.
 */
function mcpBindings() {
  const { _meta: _left, ...hashed } = RESULT;
  const bindResultSection = { result: RESULT, expected: bindResult(RESULT) };
  check("bindResult", bindResultSection.expected, encode(sha256(utf8("result\n" + canonicalize(hashed)))));
  const bindMcpCallSection = { ...MCP_CALL, expected: bindMcpCall(MCP_CALL.tool, MCP_CALL.callId, MCP_CALL.args) };
  const callText = `tools/call\n${MCP_CALL.tool}\n${MCP_CALL.callId}\n${canonicalize(MCP_CALL.args)}`;
  check("bindMcpCall", bindMcpCallSection.expected, encode(sha256(utf8(callText))));
  return { bindMcpCall: bindMcpCallSection, bindResult: bindResultSection };
}

/**
 * The Merkle section's tree: depth 8, three leaves in slots 0 to 2 and opaque padding elsewhere. Slot 3's padding hash and
 * the padding subtree hashes above level 1 (one per level 2 to 7) are recorded as they are, since the padding is not derived.
 */
const MERKLE = {
  rootId: "merkle-vector",
  depth: 8,
  leaves: [
    { salt: "-72t5JB2o5-0_DBVICoNQg", path: "gateway/orders/payment" },
    { salt: "ujLZXNGXFps4j4nU0wX2Yw", path: "gateway/orders" },
    { salt: "izKXq4MjEbVHm7fWohfcuA", path: "gateway/search" },
  ],
  padSlot3: "WNvdj6tvsMs2Jb8wPRXSqllJVXM5Zze7N1X_flvMOaY",
  paddingAbove: [
    "X06nacS-ouvnBG6KnPfT2pJc-Mj2t_abv_cMQyLyv-M", "olRUm8Cy7HiRHy8L4sV--BhtR4rqYEDgEzikzD3oHVs", "Pd_M0oMDh2waooX3WuTZvRXzCn65rFu3mBMDV50-3gk",
    "sSQiqDmBAYLdZsjjdFGBcAfrr7GTBIdyf-JYjzifhhA", "iJH4gNbjMmaFIrADBEO2WHDKNFM7YXeaR6Kp-X_NLMw", "Jwd3p1rdO_wwDGnhA7RAz-9hncnnPwDTs39m1magsK0",
  ],
};

/** The sections every implementation of the session and binding primitives replays, each output computed by the library. */
function sharedPrimitives() {
  const fixedInputs = Object.fromEntries(
    Object.entries(FIXED_INPUTS).map(([name, f]) => [name, { ...f, encoded: encode(fixedBytes(f.start, f.length)) }]),
  );
  const input = (name: string | null) => (name === null ? null : (fixedInputs[name] as { encoded: string }).encoded);
  // Each id by hand (sessions.md, The session id): the hash of 0x02, the flags, the hash of each root signature that
  // is present, the two nonces and the hash of the keys' JCS.
  const bytesOf = (name: keyof typeof FIXED_INPUTS) => fixedBytes(FIXED_INPUTS[name].start, FIXED_INPUTS[name].length);
  const sigHash = (name: keyof typeof FIXED_INPUTS | null) => (name === null ? new Uint8Array(0) : sha256(bytesOf(name)));
  const idByHand = (c: (typeof SESSION_ID_CASES)[number]) =>
    encode(sha256(concat(
      Uint8Array.of(0x02, (c.clientRootSig === null ? 0 : 1) | (c.serverRootSig === null ? 0 : 2)),
      sigHash(c.clientRootSig), sigHash(c.serverRootSig), bytesOf("clientNonce"), bytesOf("serverNonce"),
      sha256(utf8(canonicalize(SESSION_ID_KEYS))),
    )));
  const deriveSessionIdSection = {
    keys: SESSION_ID_KEYS,
    cases: SESSION_ID_CASES.map((c) => {
      const expected = idByHand(c);
      const got = deriveSessionId(input(c.clientRootSig), input(c.serverRootSig), fixedInputs.clientNonce.encoded, fixedInputs.serverNonce.encoded, SESSION_ID_KEYS);
      check(`deriveSessionId ${c.name}`, got, expected);
      return { ...c, expected };
    }),
  };
  const bindResponseSection = { ...RESPONSE, expected: bindResponse(RESPONSE.resultHash, RESPONSE.callId) };
  // The response binding has no prefix: it is the hash of the result hash, a newline and the call id.
  const responseBytes = utf8(`${RESPONSE.resultHash}\n${RESPONSE.callId}`);
  check("bindResponse", bindResponseSection.expected, encode(sha256(responseBytes)));
  const bindPromptSection = { prompt: PROMPT, expected: bindPrompt(PROMPT) };

  const leafHashes = MERKLE.leaves.map((l) => leafHash(decode(l.salt), l.path));
  const level0 = [...leafHashes, decode(MERKLE.padSlot3)];
  const level1 = [nodeHash(level0[0]!, level0[1]!), nodeHash(level0[2]!, level0[3]!)];
  let root = nodeHash(level1[0]!, level1[1]!);
  for (const pad of MERKLE.paddingAbove) root = nodeHash(root, decode(pad));
  const siblingsOf = (slot: number): string[] => [
    encode(level0[slot ^ 1]!), encode(level1[(slot >> 1) ^ 1]!), ...MERKLE.paddingAbove,
  ];
  const dirsOf = (slot: number) => Array.from({ length: MERKLE.depth }, (_, level) => ((slot >> level) & 1 ? "R" : "L")).join("");
  const proofs: Record<string, MerkleProof> = {};
  const proofHeaders: Record<string, string> = {};
  MERKLE.leaves.forEach((l, slot) => {
    proofs[l.path] = { leafSalt: l.salt, siblings: siblingsOf(slot), dirs: dirsOf(slot), rootId: MERKLE.rootId };
    if (!provesPath(proofs[l.path], l.path, root, MERKLE.rootId)) {
      throw new Error(`merkle proof for ${l.path} does not verify`);
    }
    proofHeaders[l.path] = encodeProof(proofs[l.path]!);
    check(`merkle proof header for ${l.path}`, readProof(proofHeaders[l.path]!), proofs[l.path]);
  });
  const merkle = {
    leaves: MERKLE.leaves.map((l, i) => ({ ...l, hash: encode(leafHashes[i]!) })),
    nodes: [{ left: encode(level0[0]!), right: encode(level0[1]!), hash: encode(level1[0]!) }],
    root: encode(root),
    proofs,
    proofHeaders,
  };
  return {
    fixedInputs,
    deriveSessionId: deriveSessionIdSection,
    bindPrompt: bindPromptSection,
    bindResponse: bindResponseSection,
    merkle,
  };
}

/** A block of the vectors: its readable value, as received. */
type BlockJson = { items: Record<string, JsonValue[]>; requires: string[] };

/** The block that attaches nothing, whose stamp commits to "". */
const EMPTY: BlockJson = { items: {}, requires: [] };

/** A block's commitment, its stamp's ext; the library's reader takes it first, so it is a block. */
const extOf = (block: BlockJson): string => commitBlock(blockOf(block as unknown as JsonValue));

/** b64url(SHA-256(JCS(value))) for any value, as a stamp would commit to it were it a block that is not empty. */
const hashOf = (value: JsonValue): string => encode(sha256(writeWire(value)));

/** blocks.read: tokens read as blocks, and blocks.commit: blocks, their JCS text and their stamps' ext. */
function blocksSection() {
  const named = (name: string, items: JsonValue[] = [], requires: string[] = []): BlockJson =>
    ({ items: { [name]: items }, requires });
  // The text of a token holding one block whose one item is `depth` arrays deep: the array of blocks is one level, the
  // block two, its items three and the item's list four, so an item 28 deep is at the depth limit of 32.
  const nested = (depth: number) => `[{"items":{"example":[${"[".repeat(depth)}${"]".repeat(depth)}]},"requires":[]}]`;
  const textToken = (text: string) => encode(utf8(text));
  const readCase = (name: string, token: string, blocks: JsonValue | null) => {
    const read = readOr(() => JSON.parse(JSON.stringify(readBlocks(token))) as JsonValue);
    const expected = blocks === null ? "REFUSED" : "OK";
    check(`blocks read ${name}`, read === undefined ? "REFUSED" : "OK", expected);
    if (blocks !== null) check(`blocks read ${name} gives`, read, blocks);
    return { name, token, expected, blocks };
  };
  const reads = (name: string, blocks: JsonValue) => readCase(name, tokenOf(blocks), blocks);
  const refuses = (name: string, value: JsonValue) => readCase(name, tokenOf(value), null);
  const deepest = JSON.parse(nested(28)) as JsonValue;
  // every character a name may hold, 32 of them
  const NAME_32 = "abcdefghijklmnopqrstuvwxyz-01234";
  const read = [
    reads("no blocks", []),
    reads("one empty block", [EMPTY]),
    reads("the wire.md example", [EMPTY, named("example", [{ note: "..." }], ["example"])]),
    reads("a name only in requires", [{ items: {}, requires: ["example"] }]),
    reads("a name only in items", [named("example", [{ note: "n1" }])]),
    reads("an extension named constructor, with one item", [named("constructor", [{ note: "c1" }])]),
    reads("a name of 32 characters", [named(NAME_32, [], [NAME_32])]),
    reads("items of every JSON type", [
      named("example", [null, true, false, 0, 9007199254740991, "", "é", [], {}, [1, [2]], { a: { b: null } }]),
    ]),
    readCase("an item at the depth limit", textToken(nested(28)), deepest),
    refuses("a block with another member", [{ ...EMPTY, note: "n1" }]),
    refuses("a block with no items", [{ requires: [] }]),
    refuses("a block with no requires", [{ items: {} }]),
    refuses("a name Example in items", [named("Example")]),
    refuses("a name Example in requires", [{ items: {}, requires: ["Example"] }]),
    refuses("a name of 33 characters", [named(NAME_32 + "5")]),
    refuses("an empty name", [named("")]),
    refuses("a value in items that is an object", [{ items: { example: {} }, requires: [] }]),
    refuses("items an array", [{ items: [], requires: [] }]),
    refuses("requires unsorted", [{ items: {}, requires: ["influence", "example"] }]),
    refuses("a name twice in requires", [{ items: {}, requires: ["example", "example"] }]),
    refuses("a number in requires", [{ items: {}, requires: [7] }]),
    refuses("an object in place of the array", EMPTY),
    refuses("null in place of the array", null),
    readCase("the array's JCS bytes after a space", textToken(" " + canonicalize([EMPTY])), null),
    readCase("an item one level past the depth limit", textToken(nested(29)), null),
  ];
  // Each commitment by hand: "" for the empty block, else b64url(SHA-256(the JCS text)), which sorts member names and
  // keeps every list in the order written.
  const commitCase = (name: string, block: BlockJson, jcs: string) => {
    const ext = extOf(block);
    check(`blocks commit ${name} JCS`, canonicalize(block), jcs);
    check(`blocks commit ${name}`, ext, block === EMPTY ? "" : encode(sha256(utf8(jcs))));
    return { name, block, jcs, ext };
  };
  const commit = [
    commitCase("the empty block", EMPTY, '{"items":{},"requires":[]}'),
    commitCase("a name with no items", named("example"), '{"items":{"example":[]},"requires":[]}'),
    commitCase("a name only in requires", { items: {}, requires: ["example"] }, '{"items":{},"requires":["example"]}'),
    commitCase(
      "the wire.md example's second block", named("example", [{ note: "..." }], ["example"]),
      '{"items":{"example":[{"note":"..."}]},"requires":["example"]}',
    ),
    commitCase(
      "two names, each list in the order written",
      { items: { influence: [3, 1, 2], example: [{ note: "b" }, { note: "a" }] }, requires: [] },
      '{"items":{"example":[{"note":"b"},{"note":"a"}],"influence":[3,1,2]},"requires":[]}',
    ),
  ];
  return { read, commit };
}

type PolicyName = "client" | "server" | "mesh" | "mesh-second" | "mesh-relabelled" | "ops";

/** The names in `otherKeys`: key texts that are not this file's keys. */
type OtherKeyName =
  | "pi-mldsa44" | "client-policy-mldsa44" | "server-policy-mldsa44" | "pi-short" | "client-policy-short" | "bare"
  | "client-policy-bare";
/** A key a case names: one of this file's, by its public key, or one of `otherKeys`. */
type AnyKeyName = KeyName | OtherKeyName;

/** A pinned keyring or root of a case with several: the keyring's service-to-key-name map or the root's policy, and its window. */
type KeyringPin = { keyring: Record<string, AnyKeyName>; notAfter?: number };
type RootPin = { policy: PolicyName; notAfter?: number };

/** A hand-over as the file records it: for each name acted on, one entry per stamp in chain order. */
type HandOverJson = Record<string, { svc: string; items: JsonValue[] | null }[]>;

type Expected = { reason: string; suspectSvc: string; suspectInst: string; handOver: HandOverJson | null };

/** A verifier's result as the file records it, its hand-over a plain object of plain values. */
function outcomeOf(result: ChainVerification): Expected {
  const handOver = result.handOver === null ? null
    : (JSON.parse(JSON.stringify(Object.fromEntries(result.handOver))) as HandOverJson);
  return { reason: result.reason, suspectSvc: result.suspectSvc, suspectInst: result.suspectInst, handOver };
}

/** What a verify case shares with an offline one. */
type CaseInputs = {
  name: string;
  chain: Stamp[];
  expectedBind: string;
  /** The blocks as received, null for no token; `blocksToken`, when set, is the token in their place. */
  blocks: JsonValue[] | null;
  blocksToken?: string;
  actsOn: string[];
  allowedExtensions: string[] | null;
  policy: PolicyName;
  proofRoute: string | null;
  receiver: string;
  receiverInRoute: boolean;
  keyring: Record<string, AnyKeyName>;
  allowedOrigins: string[];
  sess: string;
  nonceKey: string;
  /** A proof received in place of the policy's: its readable value, whose token the case carries as `proofToken`. */
  proof?: JsonValue;
  /** The token received for `proof`, where it is not the JCS of that value. */
  proofToken?: string;
  /** Whether the case's nonce key is spent after its last use, where the case states it. */
  keySpent?: boolean;
};

/** A case's blocks token: the one it sets, else null for no blocks, else the token of its blocks. */
const blocksTokenOf = (c: Pick<CaseInputs, "blocks" | "blocksToken">): string | null =>
  c.blocksToken ?? (c.blocks === null ? null : tokenOf(c.blocks));

/** A case's extension settings, built and checked by the library. */
const settingsOf = (c: Pick<CaseInputs, "actsOn" | "allowedExtensions">) =>
  extensionSettings(c.actsOn, c.allowedExtensions ?? undefined);

/** A hand-over's entries for one name: each stamp's signer and the items its block holds, or null. */
const entries = (...pairs: [string, JsonValue[] | null][]) => pairs.map(([svc, items]) => ({ svc, items }));

/** Whether `read` reads the item, as an entry or a label: a reader that refuses it throws. */
const readsAs = (read: (item: JsonValue) => unknown, item: JsonValue): boolean =>
  readOr(() => read(item)) !== undefined;

/**
 * The member `influence`: everything that needs the influence extension's rules (influence.md). Every answer is
 * stated by hand and checked against the library.
 */
function influenceSection(run: {
  A_LABEL: JsonValue; SESSION_ENTRIES: JsonValue[]; RESULT_HASH: string;
  recordedCall: { name: string; expected: { reason: string }[] };
}) {
  type Item = Record<string, JsonValue>;
  const [THIRD_PARTY, PRIVATE_ALICE] = run.SESSION_ENTRIES as [Item, Item];
  const PRIVATE_BOB = { cls: "private", src: "github:acme/app#7", h: "h3", owner: "bob" };
  const PUBLIC = { cls: "public", src: "web:docs.example.org", h: "h4" };
  const LOCAL_UNTRUSTED = { cls: "local-untrusted", src: "local:notes.txt", h: "h5" };

  // An item on a request's block, read as an entry (influence.md, Entries).
  const entryCase = (name: string, item: JsonValue, reads: boolean) => {
    check(`influence entry ${name}`, readsAs(entryOf, item), reads);
    return { name, item, reads };
  };
  const entryItems = [
    entryCase("the three required members", THIRD_PARTY, true),
    entryCase("with cid", { ...THIRD_PARTY, cid: "cid-2" }, true),
    entryCase("with owner", PRIVATE_BOB, true),
    entryCase("with cid and owner", PRIVATE_ALICE, true),
    // only compared as text: an empty one is a string like any other
    entryCase("an empty cid", { ...THIRD_PARTY, cid: "" }, true),
    entryCase("a string", "third-party", false),
    entryCase("an array", ["third-party", "web:example.com", "h2"], false),
    entryCase("null", null, false),
    entryCase("another member", { ...THIRD_PARTY, note: "n1" }, false),
    // the classes are the four names exactly
    entryCase("an unknown cls", { ...THIRD_PARTY, cls: "Third-party" }, false),
    entryCase("no h", { cls: "third-party", src: "web:example.com" }, false),
    entryCase("a number as src", { ...THIRD_PARTY, src: 7 }, false),
    entryCase("a number as h", { ...THIRD_PARTY, h: 7 }, false),
    entryCase("a number as cid", { ...THIRD_PARTY, cid: 7 }, false),
    entryCase("an empty owner", { ...PRIVATE_BOB, owner: "" }, false),
    entryCase("a null owner", { ...PRIVATE_BOB, owner: null }, false),
    entryCase("a label", run.A_LABEL, false),
  ];

  // An item on a response's block, read as a label (influence.md, Content labels).
  const labelCase = (name: string, item: JsonValue, reads: boolean) => {
    check(`influence label ${name}`, readsAs(labelOf, item), reads);
    return { name, item, reads };
  };
  const LABEL = { cls: "third-party", cid: "cid-2" };
  const labels = [
    labelCase("cid and cls", LABEL, true),
    labelCase("with owner", run.A_LABEL, true),
    labelCase("an empty cid", { ...LABEL, cid: "" }, true),
    labelCase("another member", { ...LABEL, note: "n1" }, false),
    labelCase("an unknown cls", { ...LABEL, cls: "Third-party" }, false),
    labelCase("an empty owner", { ...LABEL, owner: "" }, false),
    labelCase("no cid", { cls: "third-party" }, false),
    labelCase("a number as cid", { ...LABEL, cid: 7 }, false),
    // every member a label has, and an entry's src and h besides
    labelCase("an entry", { ...THIRD_PARTY, cid: "cid-2" }, false),
  ];

  // The owner-aware rule's truth table, by hand; the rule is version 3's, unchanged.
  const TP = { cls: "third-party" } as const;
  const LU = { cls: "local-untrusted" } as const;
  const PUB = { cls: "public" } as const;
  const P = (owner?: string): InfluenceFact => (owner === undefined ? { cls: "private" } : { cls: "private", owner });
  const rule = ([
    ["own private data, untrusted content", [TP, P("alice")], "alice", false],
    ["someone else's private data", [TP, P("bob")], "alice", true],
    ["private data with no owner", [TP, P()], "alice", true],
    ["unknown destination owner", [TP, P("alice")], null, true],
    ["local-untrusted counts as untrusted", [LU, P("bob")], "alice", true],
    ["no untrusted content", [P("bob")], "alice", false],
    ["no private data", [TP], "alice", false],
    ["one foreign entry is enough", [TP, P("alice"), P("bob")], "alice", true],
    ["public is not private", [TP, PUB], "alice", false],
    ["an empty owner is unknown on both sides", [TP, P("")], "", true],
    ["nothing at all", [], "alice", false],
    ["an empty private owner is unknown", [TP, P("")], "alice", true],
    ["an empty destination owner is unknown", [TP, P("alice")], "", true],
  ] as [string, InfluenceFact[], string | null, boolean][]).map(([name, facts, destinationOwner, refused]) => {
    check(`rule ${name}`, publicWriteRefused(facts, destinationOwner ?? undefined), refused);
    return { name, influence: facts, destinationOwner, refused };
  });

  // What a request holds at an attested MCP server that acts on influence: the items handed on, one entry per stamp,
  // and the classes it served in the session; `write` is a write to a public destination.
  const requestCase = (
    name: string, stamps: StampItems[], o: { served?: InfluenceFact["cls"][]; write?: boolean; destinationOwner?: string | null },
    expected: { reason: string; everyStampNames: boolean | null },
  ) => {
    const c = {
      name, stamps, served: o.served ?? [], write: o.write ?? true,
      destinationOwner: o.destinationOwner === undefined ? "alice" : o.destinationOwner,
    };
    const decided = decideVerifiedCall(stamps, {
      isWrite: c.write, publicDestination: c.write, trustedRecord: false, served: c.served,
      ...(c.destinationOwner === null ? {} : { destinationOwner: c.destinationOwner }),
    });
    const read = readRequestInfluence(stamps);
    const got = { reason: decided.verdict, everyStampNames: read.reads ? read.everyStampNames : null };
    check(`influence request ${name}`, got, expected);
    return { ...c, expected };
  };
  const hop = (items: JsonValue[] | null): StampItems[] => [{ svc: "session", items: [] }, { svc: "pi", items }];
  const ok = { reason: "OK", everyStampNames: true };
  const denied = { reason: "INFLUENCE_DENIED", everyStampNames: true };
  const mismatch = { reason: "INFLUENCE_MISMATCH", everyStampNames: null };
  const request = [
    // no untrusted content, so someone else's private data may be written
    requestCase("every stamp names it and nothing is untrusted", hop([PRIVATE_ALICE, PUBLIC]), { destinationOwner: "bob" }, ok),
    // a block that only requires influence does not name it: a hop that may have read anything
    requestCase(PASS_ALONG_WRITE, hop(null), {}, { reason: "INFLUENCE_DENIED", everyStampNames: false }),
    requestCase(`${PASS_ALONG}, a read`, hop(null), { write: false }, { reason: "OK", everyStampNames: false }),
    requestCase("untrusted content and someone else's private data", hop([THIRD_PARTY, PRIVATE_BOB]), {}, denied),
    requestCase("untrusted content and someone else's private data, a read", hop([THIRD_PARTY, PRIVATE_BOB]), { write: false }, ok),
    requestCase("untrusted content and the destination owner's own private data", hop([THIRD_PARTY, PRIVATE_ALICE]), {}, ok),
    // a served class carries no owner, so it counts as someone else's
    requestCase("a served private class with an untrusted entry", hop([THIRD_PARTY]), { served: ["private"] }, denied),
    requestCase("an item that is not an entry, a write", hop([THIRD_PARTY, run.A_LABEL]), {}, mismatch),
    requestCase("an item that is not an entry, a read", hop([THIRD_PARTY, run.A_LABEL]), { write: false }, mismatch),
    // the item check comes first (sessions.md, The server decision, step 2 before step 3), though the block before it
    // does not name influence
    requestCase(
      "an item that is not an entry after a block that does not name it",
      [{ svc: "session", items: null }, { svc: "pi", items: [run.A_LABEL] }], {}, mismatch,
    ),
    // an earlier stamp that does not name influence refuses a public write too, though the caller's block holds only
    // entries that read and none untrusted: the rule is over every stamp, not the caller's alone
    requestCase(
      "an origin block that does not name it, the caller's entries trusted, a write",
      [{ svc: "session", items: null }, { svc: "pi", items: [PRIVATE_ALICE, PUBLIC] }], {},
      { reason: "INFLUENCE_DENIED", everyStampNames: false },
    ),
    requestCase(
      "an origin block that does not name it, the caller's entries trusted, a read",
      [{ svc: "session", items: null }, { svc: "pi", items: [PRIVATE_ALICE, PUBLIC] }], { write: false },
      { reason: "OK", everyStampNames: false },
    ),
    // no stamp to read: the every-stamp rule does not refuse, and the owner-aware rule reads what the service added
    requestCase("no stamps", [], {}, ok),
    requestCase("no stamps, the classes served refusing it", [], { served: ["third-party", "private"] }, denied),
  ];

  // What an attested MCP server that acts on influence decides for a call that writes into its trusted records
  // (influence.md, Over MCP): the trusted-records rule over the items handed on and the classes it served, and the
  // public write's rules too where `publicWrite` says the call is also one.
  const trustedWriteCase = (
    name: string, stamps: StampItems[], o: { served?: InfluenceFact["cls"][]; publicWrite?: boolean; destinationOwner?: string },
    reason: "OK" | "INFLUENCE_DENIED" | "INFLUENCE_MISMATCH",
  ) => {
    const c = { name, stamps, served: o.served ?? [], publicWrite: o.publicWrite ?? false, destinationOwner: o.destinationOwner ?? "alice" };
    const decided = decideVerifiedCall(stamps, {
      isWrite: true, publicDestination: c.publicWrite, trustedRecord: true, served: c.served, destinationOwner: c.destinationOwner,
    });
    check(`influence trusted write ${name}`, decided.verdict, reason);
    return { ...c, expected: { reason } };
  };
  const trustedWrite = [
    trustedWriteCase("every stamp names it and no entry", hop([]), {}, "OK"),
    // whose data the call read does not count, only who steered it
    trustedWriteCase("private and public entries, someone else's private data among them", hop([PRIVATE_BOB, PRIVATE_ALICE, PUBLIC]), {}, "OK"),
    trustedWriteCase("a third-party entry", hop([THIRD_PARTY]), {}, "INFLUENCE_DENIED"),
    trustedWriteCase("a local-untrusted entry", hop([LOCAL_UNTRUSTED]), {}, "INFLUENCE_DENIED"),
    // the owner-aware rule would allow a public write of this: the trusted-records rule does not read owners
    trustedWriteCase(TRUSTED_WRITE_OWN_DATA, hop([THIRD_PARTY, PRIVATE_ALICE]), {}, "INFLUENCE_DENIED"),
    trustedWriteCase("a pass-along block (as the hand-over gives it: items null)", hop(null), {}, "INFLUENCE_DENIED"),
    trustedWriteCase(
      "an origin block that does not name it, the caller's entries trusted",
      [{ svc: "session", items: null }, { svc: "pi", items: [PRIVATE_ALICE, PUBLIC] }], {}, "INFLUENCE_DENIED",
    ),
    // a served class only adds facts: a client that did not record what it was served cannot launder it
    trustedWriteCase(TRUSTED_WRITE_SERVED, hop([]), { served: ["third-party"] }, "INFLUENCE_DENIED"),
    trustedWriteCase("private and public classes served, no entry", hop([]), { served: ["private", "public"] }, "OK"),
    trustedWriteCase("also a public write, nothing untrusted and someone else's private data", hop([PRIVATE_BOB]), { publicWrite: true }, "OK"),
    trustedWriteCase(
      "also a public write, untrusted content and the destination owner's own private data",
      hop([THIRD_PARTY, PRIVATE_ALICE]), { publicWrite: true }, "INFLUENCE_DENIED",
    ),
    trustedWriteCase("an item that is not an entry", hop([run.A_LABEL]), {}, "INFLUENCE_MISMATCH"),
    // nothing handed on: no chain passed the live order here, so the record is never written, though a public
    // write with no stamps is decided over what the server served (influence.request, "no stamps")
    trustedWriteCase(TRUSTED_WRITE_NO_STAMPS, [], {}, "INFLUENCE_DENIED"),
  ];

  // What a caller that acts on influence adds for a response over MCP: `reason` is the core check's result, and
  // `stamps` what the response's blocks hold under influence, one per stamp, as the hand-over gives it on OK.
  const SRC = "server:github";
  const untrusted = [{ cls: "local-untrusted", src: SRC, h: run.RESULT_HASH }];
  const L1 = run.A_LABEL;
  const L2 = { cls: "third-party", cid: "cid-2" };
  const L3 = { cls: "public", cid: "cid-3" };
  const server = (first: JsonValue[] | null, last: JsonValue[] | null): StampItems[] =>
    [{ svc: "mcp-entry", items: first }, { svc: "github-tools", items: last }];
  const responseCase = (name: string, reason: ReasonCode | null, stamps: StampItems[] | null, expected: JsonValue[]) => {
    const c = { name, reason, stamps, src: SRC, resultHash: run.RESULT_HASH };
    check(`influence response ${name}`, responseEntries(reason, stamps ?? undefined, SRC, run.RESULT_HASH), expected);
    return { ...c, expected: { entries: expected } };
  };
  const response = [
    responseCase("verified, one label", "OK", server([L1], []), [{ cls: "private", src: SRC, h: run.RESULT_HASH, cid: "cid-1", owner: "alice" }]),
    responseCase("verified, two blocks, [] then two labels", "OK", server([], [L2, L3]), [
      { cls: "third-party", src: SRC, h: run.RESULT_HASH, cid: "cid-2" },
      { cls: "public", src: SRC, h: run.RESULT_HASH, cid: "cid-3" },
    ]),
    // every item a label, of none: no entry at all
    responseCase("verified, every block naming it with no label", "OK", server([], []), []),
    responseCase("verified, one label and one item that is not a label", "OK", server([], [L1, THIRD_PARTY]), untrusted),
    responseCase("verified, a label, and an item that is not a label in another block", "OK", server([THIRD_PARTY], [L1]), untrusted),
    responseCase("verified, a block that does not name it", "OK", server(null, [L1]), untrusted),
    responseCase("a response refused at check 9c", "EXTENSION_REQUIRED", server([], [L1]), untrusted),
    responseCase("a response whose signature fails", "BAD_SIGNATURE", server([], [L1]), untrusted),
    // An unsafe session runs no check on a result, so the caller has neither a reason nor stamps to hand over.
    responseCase("a result no check ran on, as in an unsafe session", null, null, untrusted),
  ];

  // A record set at a verifier that acts on influence: an item that does not read is the extension's code, in the
  // session and past its limits alike.
  check("influence recorded call answers", run.recordedCall.expected.map((e) => e.reason), [
    "OK", "INFLUENCE_MISMATCH", "INFLUENCE_MISMATCH", "OUTSIDE_SESSION",
  ]);

  return { entries: entryItems, labels, rule, request, trustedWrite, response, recordedCall: [run.recordedCall] };
}

export function buildVectors(): Record<string, unknown> {
  const keys = Object.fromEntries(KEY_NAMES.map((n) => [n, vectorKey(n)])) as Record<KeyName, { pub: string; priv: string }>;
  const stampBy = (fields: Omit<Stamp, "v" | "sig">, key: KeyName) => signStamp(fields, keys[key].priv);
  /** A stamp by a vector key over `bytes(unsigned)`, bytes the SDK's signer does not write. */
  const stampOver = (fields: Omit<Stamp, "v" | "sig">, key: KeyName, bytes: (s: Omit<Stamp, "sig">) => Uint8Array): Stamp => {
    const unsigned: Omit<Stamp, "sig"> = { v: 5, ...fields };
    return { ...unsigned, sig: rawSign(keys[key].priv, bytes(unsigned)) };
  };

  // Key texts that are not this file's keys. The three under mldsa44 hold a vector key's own SPKI bytes, so a
  // signature that key makes over bytes naming mldsa44 would verify for an implementation that tried them as Ed25519.
  const spkiOf = (name: KeyName) => decode(bytesTextOf(keys[name].pub));
  const otherKeys: Record<OtherKeyName, string> = {
    "pi-mldsa44": `${UNBUILT_SUITE}.${bytesTextOf(keys.pi.pub)}`,
    "client-policy-mldsa44": `${UNBUILT_SUITE}.${bytesTextOf(keys["client-policy"].pub)}`,
    "server-policy-mldsa44": `${UNBUILT_SUITE}.${bytesTextOf(keys["server-policy"].pub)}`,
    // the suite ed25519, and one byte short of a key
    "pi-short": `${ED25519}.${encode(spkiOf("pi").slice(0, 43))}`,
    "client-policy-short": `${ED25519}.${encode(spkiOf("client-policy").slice(0, 43))}`,
    // a key as version 4 wrote it, with no suite: malformed
    bare: bytesTextOf(keys.pi.pub),
    "client-policy-bare": bytesTextOf(keys["client-policy"].pub),
  };
  const isOwnKey = (name: AnyKeyName): name is KeyName => (KEY_NAMES as readonly string[]).includes(name);
  /** The public key text a case's key name stands for. */
  const keyTextOfName = (name: AnyKeyName): string => (isOwnKey(name) ? keys[name].pub : otherKeys[name]);

  // keyText: each text by its grammar alone, and for one that is well formed, its suite and whether an implementation
  // of the suite ed25519 can use it as a public key. Every answer is stated by hand.
  const NAME_OF_32 = "abcdefghijklmnopqrstuvwxyz012345";
  const sessionSpki = spkiOf("session");
  // the session key's 32 bytes under the X25519 identifier (1.3.101.110) in place of Ed25519's (1.3.101.112)
  const x25519Spki = concat(Buffer.from("302a300506032b656e032100", "hex"), sessionSpki.slice(12));
  const keyTextCase = (name: string, text: string, expected: { suite: string; usable: boolean } | null) => {
    check(`key text ${name}`, isKeyText(text), expected !== null);
    if (expected !== null) check(`key text ${name} reads as`, { suite: suiteOf(text), usable: isUsablePublicKey(text) }, expected);
    else check(`key text ${name} is no public key`, isUsablePublicKey(text), false);
    return { name, text, wellFormed: expected !== null, ...(expected ?? {}) };
  };
  const unusable = (suite: string) => ({ suite, usable: false });
  const keyText = [
    keyTextCase("a vector key", keys.session.pub, { suite: ED25519, usable: true }),
    // usable is rule 1 of the suite's rule alone: the 44-byte SPKI. This key's 32 bytes are the identity, a point of
    // small order, under which no signature verifies (rule 4); it is a key of the suite all the same.
    keyTextCase(
      "an ed25519 key whose 32 bytes are a point of small order",
      `${ED25519}.${encode(concat(sessionSpki.slice(0, 12), Uint8Array.of(1), new Uint8Array(31)))}`, { suite: ED25519, usable: true },
    ),
    keyTextCase("a suite name of three parts", "a-b-c.AAAA", unusable("a-b-c")),
    keyTextCase("a suite no implementation builds", `${UNBUILT_SUITE}.AAAA`, unusable(UNBUILT_SUITE)),
    keyTextCase("a vector key's bytes under a suite no implementation builds", otherKeys["pi-mldsa44"], unusable(UNBUILT_SUITE)),
    keyTextCase("a suite name of two parts", `${ED25519}-${UNBUILT_SUITE}.AAAA`, unusable(`${ED25519}-${UNBUILT_SUITE}`)),
    keyTextCase("a suite name of 32 characters", `${NAME_OF_32}.AAAA`, unusable(NAME_OF_32)),
    keyTextCase("a suite name of one character, over one byte", "0.AA", unusable("0")),
    keyTextCase("ed25519 over 43 bytes", otherKeys["pi-short"], unusable(ED25519)),
    keyTextCase("ed25519 over 45 bytes", `${ED25519}.${encode(concat(sessionSpki, Uint8Array.of(0)))}`, unusable(ED25519)),
    keyTextCase("ed25519 over an SPKI under the X25519 identifier", `${ED25519}.${encode(x25519Spki)}`, unusable(ED25519)),
    keyTextCase("ed25519 over a private key's bytes", keys.session.priv, unusable(ED25519)),
    keyTextCase("a key with no suite, as version 4 wrote it", otherKeys.bare, null),
    keyTextCase("the empty string", "", null),
    keyTextCase("no suite name", ".AAAA", null),
    keyTextCase("no bytes", `${ED25519}.`, null),
    keyTextCase("no dot", `${ED25519}`, null),
    keyTextCase("a suite name with a capital", "Ed25519.AAAA", null),
    keyTextCase("two dots together", `${ED25519}..AAAA`, null),
    keyTextCase("a second dot", `${ED25519}.AAAA.AAAA`, null),
    keyTextCase("a space after the suite name", `${ED25519} .AAAA`, null),
    keyTextCase("a space before the suite name", ` ${ED25519}.AAAA`, null),
    keyTextCase("a suite name starting with a hyphen", "-ed.AAAA", null),
    keyTextCase("a suite name ending with a hyphen", `${ED25519}-.AAAA`, null),
    keyTextCase("a suite name with two hyphens together", "ed--x.AAAA", null),
    keyTextCase("a suite name with an underscore", "ed_25519.AAAA", null),
    keyTextCase("a suite name of 33 characters", `${NAME_OF_32}6.AAAA`, null),
    keyTextCase("bytes with non-zero unused bits", `${ED25519}.AB`, null),
    keyTextCase("bytes with padding", `${ED25519}.AA==`, null),
    keyTextCase("bytes of a length base64url never has", `${ED25519}.A`, null),
    keyTextCase("a line feed after the bytes", `${ED25519}.AAAA\n`, null),
    keyTextCase("a line feed before the suite name", `\n${ED25519}.AAAA`, null),
    keyTextCase("a tab before the suite name", `\t${ED25519}.AAAA`, null),
    keyTextCase("a suite name with a letter outside ASCII", "\u00e9d25519.AAAA", null),
  ];
  check("otherKeys, by the grammar", Object.entries(otherKeys).map(([name, text]) => [name, isKeyText(text), isUsablePublicKey(text)]), [
    ["pi-mldsa44", true, false], ["client-policy-mldsa44", true, false], ["server-policy-mldsa44", true, false],
    ["pi-short", true, false], ["client-policy-short", true, false], ["bare", false, false], ["client-policy-bare", false, false],
  ]);

  const TOOL = "create_pull_request";
  const CALL_RCV = mcpReceiver("github", TOOL);
  const OTHER_RCV = mcpReceiver("github", "add_issue_comment");
  const LOCAL_RCV = localReceiver("read");
  const meshRoutes = [routeOf(["gateway", "orders", "payment"])];
  const mesh = policy(meshRoutes);
  const meshSecond = policy(meshRoutes, "second");
  // mesh's proofs with the rootId of the second tree: a proof that selects the second root and cannot prove against it
  const relabelledProofs = Object.fromEntries(Object.entries(mesh.proofs).map(([route, p]) => [route, { ...p, rootId: meshSecond.rootId }]));
  const policies: Record<PolicyName, Policy> = {
    client: policy([routeOf(["session", "pi", CALL_RCV]), routeOf(["session", "pi", OTHER_RCV]), routeOf(["session", "pi", LOCAL_RCV])]),
    server: policy([routeOf(["mcp-entry", "github-tools"])]),
    mesh,
    "mesh-second": meshSecond,
    "mesh-relabelled": {
      ...mesh,
      proofs: relabelledProofs,
      proofTokens: Object.fromEntries(Object.entries(relabelledProofs).map(([route, p]) => [route, writeToken(p)])),
    },
    // Routes whose nodes name operations: a node is a service, or a service and an operation joined by `#`.
    ops: policy(["gateway/orders#createOrder/payment#charge", "gateway/orders#createOrder"]),
  };
  check("the second tree has its own rootId and root", [meshSecond.rootId !== mesh.rootId, meshSecond.root !== mesh.root], [true, true]);
  const [CALL_ROUTE, OTHER_ROUTE, LOCAL_ROUTE] = policies.client.routes as [string, string, string];

  /** A proof's commitment, by hand: b64url(SHA-256(the proof's JCS)), and "" for no proof. */
  const commitOf = (proof: MerkleProof | null): string => {
    const byHand = proof === null ? "" : hashOf(proof as unknown as JsonValue);
    check("a proof's commitment", commitProof(proof), byHand);
    return byHand;
  };
  /** The commitment to the proof `policy` holds for `route`, "" for no route. */
  const committing = (policy: PolicyName, route: string | null): string =>
    commitOf(route === null ? null : policies[policy].proofs[route]!);
  /** The prev of the stamp after one signed `sig`, by hand: b64url(SHA-256("paztport-prev\n" || the sig's bytes)). */
  const after = (sig: string): string => {
    const byHand = encode(sha256(concat(utf8("paztport-prev\n"), decode(sig))));
    check("a stamp's prev", prevOf(sig), byHand);
    return byHand;
  };

  // signingBytes: the second is wire.md's worked example, with a non-ASCII inst; the third holds what JCS escapes in
  // a string, and a `|`, which version 3's delimited bytes refused and JCS writes as itself; the fourth is the second
  // under a key of another suite, whose name the bytes carry.
  const sbStamps: [Omit<Stamp, "sig">, string][] = [
    [{ v: 5, svc: "pi", inst: "pi-1", rid: "rid-1", ts: 1767225600000, sess: "sess-1", rcv: CALL_RCV, bind: "bind-1", ext: "ext-1", proof: "proof-1", prev: "prev-1" }, ED25519],
    [{ v: 5, svc: "pi", inst: "pi-é", rid: "rid-1", ts: 1767225600000, sess: "", rcv: LOCAL_RCV, bind: "bind-2", ext: "", proof: "", prev: "prev-2" }, ED25519],
    [{ v: 5, svc: "pi", inst: 'pi-"1"\n', rid: "rid|1", ts: 1767225600000, sess: "sess-1", rcv: CALL_RCV, bind: "bind-3", ext: "ext-3", proof: "proof-3", prev: "prev-3" }, ED25519],
    [{ v: 5, svc: "pi", inst: "pi-é", rid: "rid-1", ts: 1767225600000, sess: "", rcv: LOCAL_RCV, bind: "bind-2", ext: "", proof: "", prev: "prev-2" }, `${ED25519}-${UNBUILT_SUITE}`],
  ];
  const signingBytesCases = sbStamps.map(([stamp, suite]) => {
    const bytes = Buffer.from(signingBytes(stamp, suite));
    return { stamp, suite, hex: bytes.toString("hex"), text: bytes.toString("utf8") };
  });
  check("signingBytes, wire.md's worked example", signingBytesCases[1]!.text,
    'paztport-stamp\ned25519\n{"bind":"bind-2","ext":"","inst":"pi-é","prev":"prev-2","proof":"","rcv":"local:read","rid":"rid-1","sess":"","svc":"pi","ts":1767225600000,"v":5}');
  check("signingBytes, under another suite", signingBytesCases[3]!.text,
    'paztport-stamp\ned25519-mldsa44\n{"bind":"bind-2","ext":"","inst":"pi-é","prev":"prev-2","proof":"","rcv":"local:read","rid":"rid-1","sess":"","svc":"pi","ts":1767225600000,"v":5}');
  check("signingBytes UTF-8", signingBytesCases[1]!.hex.includes(Buffer.from('"pi-é"', "utf8").toString("hex")), true);
  const escaped = signingBytesCases[2]!.text;
  check("signingBytes escapes", [escaped.includes('"inst":"pi-\\"1\\"\\n"'), escaped.includes('"rid":"rid|1"')], [true, true]);

  // The client run: one prompt, an mcp call and a local step. The call's origin acts on example and adds nothing, and
  // its hop adds two items; a receiver that acts on example is handed both.
  const NOW = 1_767_225_600_000;
  const SESS = "sess-1";
  const RID = "rid-1";
  const PROMPT = "open a PR for issue #42";
  const CALL_ID = "call-1";
  const ARGS = { title: "Fix #42", body: "Closes #42", draft: false };
  const HOP_ITEMS: JsonValue[] = [{ note: "n1" }, 7];
  const ORIGIN_BLOCK: BlockJson = { items: { example: [] }, requires: [] };
  const HOP_BLOCK: BlockJson = { items: { example: HOP_ITEMS }, requires: [] };
  const BLOCKS = [ORIGIN_BLOCK, HOP_BLOCK];
  const EXAMPLE = ["example"];
  const HANDED: HandOverJson = { example: entries(["session", []], ["pi", HOP_ITEMS]) };
  const callBind = bindMcpCall(TOOL, CALL_ID, ARGS);
  // The run's origin is minted with no proof, so its `proof` is ""; the calling hop's stamp commits to the proof it
  // sends, the one for the call's route.
  const originFields = { svc: "session", inst: "pi-1", rid: RID, ts: NOW - 2000, sess: SESS, rcv: "pi", bind: bindPrompt(PROMPT), ext: extOf(ORIGIN_BLOCK), proof: "", prev: "" };
  const origin = stampBy(originFields, "session");
  /** The hop's fields after a stamp signed `prevSig`, committing to `proof`: the call's route's proof unless given. */
  const hopFields = (prevSig: string, proof: string = committing("client", CALL_ROUTE)) =>
    ({ svc: "pi", inst: "pi-1", rid: RID, ts: NOW - 1000, sess: SESS, rcv: CALL_RCV, bind: callBind, ext: extOf(HOP_BLOCK), proof, prev: after(prevSig) });
  const hop = stampBy(hopFields(origin.sig), "pi");
  const call = [origin, hop];
  /** The call with its hop's `proof` as given: what the hop signed for, whatever is then received. */
  const callCommitting = (proof: string): Stamp[] => [origin, stampBy(hopFields(origin.sig, proof), "pi")];
  /** The call whose hop sent, and so committed to, the client policy's proof for `route`, or none. */
  const callSending = (route: string | null): Stamp[] => callCommitting(committing("client", route));
  /** The call with each stamp's ext given, and `o` in both stamps' fields. */
  const callWith = (exts: [string, string], o: Partial<typeof originFields> = {}): Stamp[] => {
    const first = stampBy({ ...originFields, ext: exts[0], ...o }, "session");
    return [first, stampBy({ ...hopFields(first.sig), ext: exts[1], ...o }, "pi")];
  };
  /** The call signed over `blocks`, each stamp committing to its own. */
  const callOver = (blocks: [BlockJson, BlockJson]) => callWith([extOf(blocks[0]), extOf(blocks[1])]);
  /** The call with its origin's and its hop's times. */
  const callAt = (originTs: number, hopTs: number) => {
    const first = stampBy({ ...originFields, ts: originTs }, "session");
    return [first, stampBy({ ...hopFields(first.sig), ts: hopTs }, "pi")];
  };

  // The server's response to that call, back to pi.
  const respBind = bindResponse(bindResult({ content: [{ type: "text", text: "opened #43" }], isError: false }), CALL_ID);
  // The entry's stamp hands to the last signer, so it commits to the proof of the server's route; the response stamp
  // sends no proof.
  const SERVER_ROUTE = "mcp-entry/github-tools";
  const entryFields = { svc: "mcp-entry", inst: "entry-1", rid: RID, ts: NOW - 800, sess: SESS, rcv: "github-tools", bind: callBind, ext: "", proof: committing("server", SERVER_ROUTE), prev: "" };
  const entry = stampBy(entryFields, "mcp-entry");
  const toolsFields = { svc: "github-tools", inst: "gh-1", rid: RID, ts: NOW - 500, sess: SESS, rcv: "pi", bind: respBind, ext: "", proof: "", prev: after(entry.sig) };
  const tools = stampBy(toolsFields, "github-tools");
  /** A 64-byte signature with L, the order of the base point, added to its S, the last 32 bytes, little-endian. */
  const plusGroupOrder = (sig: string): string => {
    const bytes = decode(sig);
    const L = 2n ** 252n + 27742317777372353535851937790883648493n;
    let s = 0n;
    for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(bytes[i]!);
    s += L;
    check("S plus the group order fits 32 bytes", s < 2n ** 256n, true);
    const out = Uint8Array.from(bytes);
    for (let i = 32; i < 64; i++, s >>= 8n) out[i] = Number(s & 0xffn);
    return encode(out);
  };
  /** The response chain with each stamp's `proof` as given. */
  const responseCommitting = (entryProof: string, toolsProof: string): Stamp[] => {
    const first = stampBy({ ...entryFields, proof: entryProof }, "mcp-entry");
    return [first, stampBy({ ...toolsFields, proof: toolsProof, prev: after(first.sig) }, "github-tools")];
  };

  // A local step: its own chain, with no session, and no blocks.
  const localBind = bindLocalTool("read", { path: "notes.md" }, { callId: "tc-1", verdict: "OK" });
  const localOrigin = stampBy({ ...originFields, sess: "", ext: "" }, "session");
  const local = [localOrigin, stampBy({ svc: "pi", inst: "pi-1", rid: RID, ts: NOW - 1000, sess: "", rcv: LOCAL_RCV, bind: localBind, ext: "", proof: committing("client", LOCAL_ROUTE), prev: after(localOrigin.sig) }, "pi")];

  // Two plain HTTP hops in a mesh. The mesh policy lists one route, so the first hop's `proof` holds "": a verifier
  // at the end of the route never compares it.
  const HTTP_BIND = "bind-orders-to-payment";
  const MESH_ROUTE = "gateway/orders/payment";
  const gatewayFields = { svc: "gateway", inst: "gw-1", rid: "rid-2", ts: NOW - 1500, sess: "sess-2", rcv: "orders", bind: "bind-gateway-to-orders", ext: "", proof: "", prev: "" };
  const gateway = stampBy(gatewayFields, "gateway");
  /** The mesh chain's second hop after `first`, by `key`, committing to `policy`'s proof of the mesh route. */
  const ordersAfter = (first: Stamp, policy: PolicyName = "mesh", key: KeyName = "orders"): Stamp =>
    stampBy({ svc: "orders", inst: "ord-1", rid: "rid-2", ts: NOW - 500, sess: "sess-2", rcv: "payment", bind: HTTP_BIND, ext: "", proof: committing(policy, MESH_ROUTE), prev: after(first.sig) }, key);
  const http = [gateway, ordersAfter(gateway)];

  // Broken variants of the call.
  const strayOrigin = stampBy({ ...originFields, rcv: "search" }, "session");
  const strayCall = [strayOrigin, stampBy(hopFields(strayOrigin.sig), "pi")];
  const forgedCall = [origin, stampBy(hopFields(origin.sig), "session")];
  const strayForgedCall = [strayOrigin, stampBy(hopFields(strayOrigin.sig), "session")];
  // An origin older than the run's lifetime when the call was made.
  const staleOrigin = stampBy({ ...originFields, ts: NOW - 1000 - RUN_MAX_AGE_MS - 1 }, "session");
  const staleCall = [staleOrigin, stampBy(hopFields(staleOrigin.sig), "pi")];
  // The call's stamp `age` ms after the run's origin; a negative age puts the origin after the stamp.
  const windowCall = (age: number) => [origin, stampBy({ ...hopFields(origin.sig), ts: origin.ts + age }, "pi")];
  // Malformed stamps, built by hand: the parse comes before signatures.
  const { rcv: _rcv, ...hopWithoutRcv } = hop;
  const malformed = (last: unknown) => [origin, last] as unknown as Stamp[];
  // A stamp of version 3 beside a current one, and one that carries version 3's `infl` in place of `ext`.
  const wrongVersionCall = [origin, { ...hop, v: 3 }] as unknown as Stamp[];
  // A stamp whose v is 4, and one with version 4's eleven members: no `proof`.
  const versionFourCall = [origin, { ...hop, v: 4 }] as unknown as Stamp[];
  const { proof: _hopProof, ...hopWithoutProof } = hop;
  const { ext: hopExt, ...hopWithoutExt } = hop;
  const inflCall = malformed({ ...hopWithoutExt, infl: hopExt });

  const CALL_KEY = nonceKey([RID, CALL_ID, "req"]);
  const MESH_KEY = nonceKey(["rid-2", "orders", "payment", "req"]);
  const clientCall: Omit<CaseInputs, "name"> = {
    chain: call, expectedBind: callBind, blocks: BLOCKS, actsOn: EXAMPLE, allowedExtensions: null, policy: "client", proofRoute: CALL_ROUTE,
    receiver: CALL_RCV, receiverInRoute: true, keyring: { session: "session", pi: "pi" }, allowedOrigins: ["session"], sess: SESS, nonceKey: CALL_KEY,
  };
  /** A case that carries no blocks token and acts on nothing, as every chain off the client's call does. */
  const NO_BLOCKS = { blocks: null, actsOn: [], allowedExtensions: null };
  const resolveKeyring = (k: Record<string, AnyKeyName>) => Object.fromEntries(Object.entries(k).map(([svc, name]) => [svc, keyTextOfName(name)]));
  const rootOf = (name: CaseInputs["policy"]) => decode(policies[name].root);
  const proofTokenOf = (c: { policy: CaseInputs["policy"]; proofRoute: string | null }) =>
    c.proofRoute === null ? null : policies[c.policy].proofTokens[c.proofRoute]!;

  /** A verify case's pinned policy window unless it sets its own: 2100-01-01, far past `now`. */
  const PINNED_NOT_AFTER = 4_102_444_800_000;
  type Live = CaseInputs & {
    peer: Peer | null; peers?: (Peer | null)[]; uses: number; policyNotAfter?: number; keyrings?: KeyringPin[];
    roots?: RootPin[]; nonceTtlMs?: number;
    /** The proof route of each use, in place of the one `proofRoute` for them all; its last is `proofRoute`. */
    proofRoutes?: (string | null)[];
  };
  /** A live member's window: the format requires an integer. */
  const windowOf = (name: string, notAfter: number | undefined): number => {
    if (notAfter === undefined) throw new Error(`verify ${name}: a live keyring or root has no notAfter`);
    return notAfter;
  };
  const live = (c: Live, expected: Expected) => {
    // the cache remembers for the run's lifetime and the call window together, unless the case sets its own
    const nonceTtlMs = c.nonceTtlMs ?? NONCE_TTL_MS;
    const nonces = new NonceCache(nonceTtlMs);
    const policyNotAfter = c.policyNotAfter ?? PINNED_NOT_AFTER;
    // one keyring and one root, each with the case's policy window, unless the case pins several (each with its own, in a verify case)
    const cfg = {
      keyrings: c.keyrings === undefined ? [{ keys: resolveKeyring(c.keyring), notAfter: policyNotAfter }]
        : c.keyrings.map((k) => ({ keys: resolveKeyring(k.keyring), notAfter: windowOf(c.name, k.notAfter) })),
      roots: c.roots === undefined ? [{ root: rootOf(c.policy), rootId: policies[c.policy].rootId, notAfter: policyNotAfter }]
        : c.roots.map((r) => ({ root: rootOf(r.policy), rootId: policies[r.policy].rootId, notAfter: windowOf(c.name, r.notAfter) })), allowedOrigins: c.allowedOrigins,
      sess: c.sess, nonces, nonceKey: c.nonceKey, now: NOW, callMaxAgeMs: CALL_MAX_AGE_MS, runMaxAgeMs: RUN_MAX_AGE_MS, policyNotAfter,
      extensions: settingsOf(c),
    };
    // the case's policyNotAfter is the pinning factory's: the earlier of the latest keyring and the latest root window
    check(`verify ${c.name} policyNotAfter`, policyNotAfter, pinnedNotAfter(cfg.keyrings, cfg.roots));
    const chainToken = chainTokenOf(c.name, c.chain);
    const blocksToken = blocksTokenOf(c);
    const input = {
      chain: chainToken, expectedBind: c.expectedBind, blocks: blocksToken,
      receiver: c.receiver, receiverInRoute: c.receiverInRoute,
    };
    // each use is sent by its own peer when the case has `peers`, else by `peer`
    const peers = c.peers ?? Array.from({ length: c.uses }, () => c.peer);
    if (peers.length !== c.uses) throw new Error(`verify ${c.name}: a peer per use`);
    // each use receives its own proof when the case has `proofRoutes`, else the case's one
    if (c.proofRoutes !== undefined && (c.proofRoutes.length !== c.uses || c.proofRoutes[c.uses - 1] !== c.proofRoute || c.proof !== undefined)) {
      throw new Error(`verify ${c.name}: a proof route per use, the last the case's own`);
    }
    const proofToken = c.proof === undefined ? undefined : c.proofToken ?? tokenOf(c.proof);
    const proofs = c.proofRoutes?.map((proofRoute) => proofTokenOf({ policy: c.policy, proofRoute }))
      ?? Array.from({ length: c.uses }, () => proofToken ?? proofTokenOf(c));
    let result: ChainVerification | undefined;
    peers.forEach((peer, i) => {
      const sent = { ...input, proof: proofs[i]! };
      result = verifyChain(peer === null ? sent : { ...sent, peer }, cfg);
    });
    check(`verify ${c.name}`, outcomeOf(result!), expected);
    // whether the key is spent after the last use: asking records it, and the cache is not used again
    if (c.keySpent !== undefined) check(`verify ${c.name} spends its key`, nonces.seenBefore(c.nonceKey, NOW), c.keySpent);
    const {
      name, chain, expectedBind, blocks, actsOn, allowedExtensions, policy: p, proofRoute, receiver, receiverInRoute, peer, keyring,
      allowedOrigins, sess, nonceKey: key, uses,
    } = c;
    return {
      name, chain, chainToken, expectedBind, blocks, blocksToken, actsOn, allowedExtensions, policy: p, proofRoute,
      ...(c.proofRoutes === undefined ? {} : { proofRoutes: c.proofRoutes }),
      ...(c.proof === undefined ? {} : { proof: c.proof, proofToken }), receiver,
      receiverInRoute, ...(c.peers === undefined ? { peer } : { peers: c.peers }),
      ...(c.keyrings === undefined ? { keyring } : { keyrings: c.keyrings }), ...(c.roots === undefined ? {} : { roots: c.roots }),
      allowedOrigins, sess, nonceKey: key, now: NOW, callMaxAgeMs: CALL_MAX_AGE_MS,
      runMaxAgeMs: RUN_MAX_AGE_MS, nonceTtlMs, policyNotAfter, uses, ...(c.keySpent === undefined ? {} : { keySpent: c.keySpent }),
      expected,
    };
  };
  const ok = (svc: string, inst: string, handOver: HandOverJson): Expected =>
    ({ reason: "OK", suspectSvc: svc, suspectInst: inst, handOver });
  const no = (reason: string, svc = "", inst = ""): Expected =>
    ({ reason, suspectSvc: svc, suspectInst: inst, handOver: null });
  const callCase = (name: string, extra: Partial<Live> = {}): Live => ({ name, ...clientCall, peer: null, uses: 1, ...extra });
  /** A call case signed over `blocks`, which it carries. */
  const blocksCase = (name: string, blocks: [BlockJson, BlockJson], extra: Partial<Live> = {}): Live =>
    callCase(name, { chain: callOver(blocks), blocks, ...extra });
  const responseCase: Live = {
    name: "response ok", chain: [entry, tools], expectedBind: respBind, ...NO_BLOCKS, policy: "server", proofRoute: SERVER_ROUTE,
    receiver: "pi", receiverInRoute: false, peer: null, keyring: { "mcp-entry": "mcp-entry", "github-tools": "github-tools" },
    allowedOrigins: ["mcp-entry"], sess: SESS, nonceKey: nonceKey([RID, CALL_ID, "resp"]), uses: 1,
  };
  const SEARCH: Peer = { svc: "search", inst: "10.0.0.9" };
  const PI: Peer = { svc: "pi", inst: "10.0.0.7" };
  // Blocks the cases below alter or extend: the hop's item altered after signing; the hop also naming influence, an
  // opaque second name; the hop, or the origin, requiring influence; a requires-only hop; a hop listing constructor.
  const ALTERED: BlockJson[] = [ORIGIN_BLOCK, { items: { example: [{ note: "n2" }, 7] }, requires: [] }];
  const WITH_INFLUENCE: BlockJson = { items: { example: HOP_ITEMS, influence: [{ note: "i1" }] }, requires: [] };
  const HOP_REQUIRES: BlockJson = { items: { example: HOP_ITEMS }, requires: ["influence"] };
  const ORIGIN_REQUIRES: BlockJson = { items: { example: [] }, requires: ["influence"] };
  const CONSTRUCTOR_ITEMS: JsonValue[] = [{ note: "c1" }];
  const NO_HAND_OVER = { example: entries(["session", null], ["pi", null]) };
  const verify = [
    live(callCase("mcp call ok"), ok("pi", "pi-1", HANDED)),
    live(
      {
        name: "http hops ok", chain: http, expectedBind: HTTP_BIND, ...NO_BLOCKS, policy: "mesh", proofRoute: "gateway/orders/payment",
        receiver: "payment", receiverInRoute: true, peer: null, keyring: { gateway: "gateway", orders: "orders" }, allowedOrigins: ["gateway"],
        sess: "sess-2", nonceKey: MESH_KEY, uses: 1,
      },
      ok("orders", "ord-1", {}),
    ),
    live(responseCase, ok("github-tools", "gh-1", {})),
    live(
      callCase("local step ok", {
        chain: local, expectedBind: localBind, ...NO_BLOCKS, proofRoute: LOCAL_ROUTE, receiver: LOCAL_RCV, sess: "", nonceKey: nonceKey([RID, "tc-1", "local"]),
      }),
      ok("pi", "pi-1", {}),
    ),
    live(callCase("receiver chain broken", { chain: strayCall }), no("BINDING_MISMATCH")),
    live(callCase("wrong receiver", { receiver: OTHER_RCV }), no("BINDING_MISMATCH")),
    live(callCase("peer ok", { peer: PI }), ok("pi", "10.0.0.7", HANDED)),
    live(callCase("peer mismatch", { peer: SEARCH }), no("PEER_MISMATCH", "search", "10.0.0.9")),
    live(callCase("peer blamed on bad signature", { chain: forgedCall, peer: SEARCH }), no("BAD_SIGNATURE", "search", "10.0.0.9")),
    live(callCase("no peer, bad signature", { chain: forgedCall }), no("BAD_SIGNATURE")),
    // An unproven route, reached with exactly the proof, or the absence of one, that the last stamp committed to: with
    // no peer a call's names its last signer.
    live(callCase("no peer, path not allowed", { chain: callSending(OTHER_ROUTE), proofRoute: OTHER_ROUTE, keySpent: true }), no("PATH_NOT_ALLOWED", "pi", "pi-1")),
    live(callCase("no peer, no proof", { chain: callSending(null), proofRoute: null, keySpent: true }), no("PATH_NOT_ALLOWED", "pi", "pi-1")),
    live(callCase("a peer, path not allowed", { chain: callSending(OTHER_ROUTE), proofRoute: OTHER_ROUTE, peer: PI }), no("PATH_NOT_ALLOWED", "pi", "10.0.0.7")),
    live(callCase("replay", { uses: 2 }), no("REPLAY")),
    live(callCase("a nonce cache 1 ms short of the run's lifetime and the call window", { nonceTtlMs: NONCE_TTL_MS - 1 }), no("REPLAY")),
    live(callCase("a nonce cache of twice the call window", { nonceTtlMs: 2 * CALL_MAX_AGE_MS }), no("REPLAY")),
    live(callCase("a nonce cache 1 ms short, sent by its signer", { nonceTtlMs: NONCE_TTL_MS - 1, peer: PI }), no("REPLAY", "pi", "10.0.0.7")),
    live(callCase("an item altered", { blocks: ALTERED }), no("EXTENSION_MISMATCH")),
    // Refusals no other case reaches: checks 3, 4 (the link), 5 and 6.
    live(callCase("an origin that is not allowed", { allowedOrigins: ["gateway"] }), no("BAD_ORIGIN")),
    live(callCase("a stamp linked to another origin", { chain: [origin, stampBy(hopFields(strayOrigin.sig), "pi")] }), no("BROKEN_LINK")),
    live(callCase("a stamp with another rid", { chain: [origin, stampBy({ ...hopFields(origin.sig), rid: "rid-other" }, "pi")] }), no("RID_MISMATCH")),
    live(callCase("a stamp from another session", { sess: "sess-other" }), no("SESSION_UNKNOWN")),
    // The check order: signatures before receivers; the peer before the route.
    live(callCase("bad signature beats bad receiver", { chain: strayForgedCall }), no("BAD_SIGNATURE")),
    live(callCase("the peer fails before the route", { chain: callSending(OTHER_ROUTE), proofRoute: OTHER_ROUTE, peer: SEARCH }), no("PEER_MISMATCH", "search", "10.0.0.9")),
    live({ ...responseCase, name: "response to wrong receiver", receiver: "other" }, no("BINDING_MISMATCH")),
    // Operations named in rcv: a hop addresses the next service, with an operation of it or none, and the route carries them.
    ...(() => {
      const opsCase = (name: string, firstRcv: string, receiver: string, expected: Expected) => {
        // each hop commits to the proof it sent: the gateway to the one for its call's route, orders to the full route's
        const first = stampBy({ ...gatewayFields, rcv: firstRcv, proof: committing("ops", "gateway/orders#createOrder") }, "gateway");
        const chain = [first, stampBy({ svc: "orders", inst: "ord-1", rid: "rid-2", ts: NOW - 500, sess: "sess-2", rcv: "payment#charge", bind: HTTP_BIND, ext: "", proof: committing("ops", "gateway/orders#createOrder/payment#charge"), prev: after(first.sig) }, "orders")];
        return live(
          {
            name, chain, expectedBind: HTTP_BIND, ...NO_BLOCKS, policy: "ops", proofRoute: "gateway/orders#createOrder/payment#charge", receiver,
            receiverInRoute: true, peer: null, keyring: { gateway: "gateway", orders: "orders" }, allowedOrigins: ["gateway"], sess: "sess-2",
            nonceKey: nonceKey(["rid-2", "orders", "payment#charge", "req"]), uses: 1,
          },
          expected,
        );
      };
      return [
        opsCase("an operation named in rcv", "orders#createOrder", "payment#charge", ok("orders", "ord-1", {})),
        opsCase("a chain naming another operation", "orders#createOrder", "payment#refund", no("BINDING_MISMATCH")),
        opsCase("an operation, at a receiver that names none", "orders#createOrder", "payment", no("BINDING_MISMATCH")),
        opsCase("an inner rcv naming another service's operation", "search#find", "payment#charge", no("BINDING_MISMATCH")),
        opsCase("an empty operation", "orders#", "payment#charge", no("BINDING_MISMATCH")),
        opsCase("an inner operation holding a `/`", "orders#a/b", "payment#charge", no("BINDING_MISMATCH")),
        opsCase("an inner operation holding a `#`", "orders#a#b", "payment#charge", no("BINDING_MISMATCH")),
        // An operation is a route node, which holds no `|`: the signed bytes take it, the receiver check refuses it.
        opsCase("an inner operation holding a `|`", "orders#a|b", "payment#charge", no("BINDING_MISMATCH")),
        // orders committed to the proof it sent, so the unproven route is its own doing
        opsCase("a proof for another operation's route", "orders#getOrder", "payment#charge", no("PATH_NOT_ALLOWED", "orders", "ord-1")),
      ];
    })(),
    // Malformed stamps: a stamp of an earlier version, or a field of another type or missing, does not read.
    live(callCase("a stamp whose v is 3", { chain: wrongVersionCall }), no("CHAIN_MISSING")),
    live(callCase("a stamp whose v is 4", { chain: versionFourCall }), no("CHAIN_MISSING")),
    live(callCase("a stamp with no proof, as version 4 had", { chain: malformed(hopWithoutProof) }), no("CHAIN_MISSING")),
    live(callCase("a non-string proof", { chain: malformed({ ...hop, proof: null }) }), no("CHAIN_MISSING")),
    live(callCase("a stamp with infl in place of ext", { chain: inflCall }), no("CHAIN_MISSING")),
    live(callCase("stamp with no rcv", { chain: malformed(hopWithoutRcv) }), no("CHAIN_MISSING")),
    live(callCase("non-string rcv", { chain: malformed({ ...hop, rcv: 7 }) }), no("CHAIN_MISSING")),
    // A `|` is no delimiter in the signed bytes: in rid and inst it signs and verifies, and a service named with
    // one is looked up like any other name, and has no key.
    live(
      callCase("a `|` in rid and inst", { chain: callWith([extOf(ORIGIN_BLOCK), extOf(HOP_BLOCK)], { rid: "rid|1", inst: "pi|1" }), nonceKey: nonceKey(["rid|1", CALL_ID, "req"]) }),
      ok("pi", "pi|1", HANDED),
    ),
    live(callCase("a `|` in a service name that has no key", { chain: [origin, stampBy({ ...hopFields(origin.sig), svc: "p|i" }, "pi")] }), no("BAD_SIGNATURE")),
    // Suites (wire.md, Suites): a key the verifier cannot use is its service's key still and verifies nothing, the
    // suite's name is in the signed bytes, and a link is the hash of the signature before it.
    ...(() => {
      const sessionRing = { session: "session" } as const;
      // pi's own signature over the stamp's signed bytes naming the suite of the key the keyring gives it
      const underMldsa = stampOver(hopFields(origin.sig), "pi", (u) => signingBytes(u, UNBUILT_SUITE));
      // version 4's bytes: the prefix, then the stamp, with no suite line
      const noSuiteLine = stampOver(hopFields(origin.sig), "pi", (u) => utf8("paztport-stamp\n" + canonicalize(u)));
      check("a stamp over version 4's bytes", Buffer.from(signingBytes(noSuiteLine, ED25519)).toString("utf8").startsWith("paztport-stamp\ned25519\n{"), true);
      return [
        live(callCase("a signer whose only key is in a suite the verifier does not implement", { chain: [origin, underMldsa], keyring: { ...sessionRing, pi: "pi-mldsa44" } }), no("BAD_SIGNATURE")),
        live(callCase("a signer whose only key is ed25519 bytes that are not a key", { keyring: { ...sessionRing, pi: "pi-short" } }), no("BAD_SIGNATURE")),
        // the unusable key is another service's: every other service still verifies
        live(callCase("a keyring holding a key the verifier cannot use still verifies its other services", { keyring: { session: "session", pi: "pi", orders: "pi-mldsa44", gateway: "pi-short" } }), ok("pi", "pi-1", HANDED)),
        live(callCase("a signer with one unusable and one good key across two keyrings", {
          keyrings: [{ keyring: { ...sessionRing, pi: "pi-mldsa44" }, notAfter: PINNED_NOT_AFTER }, { keyring: { pi: "pi" }, notAfter: PINNED_NOT_AFTER }],
        }), ok("pi", "pi-1", HANDED)),
        live(callCase("a stamp signed over version 4's bytes, with no suite line", { chain: [origin, noSuiteLine] }), no("BAD_SIGNATURE")),
        live(callCase("a prev holding the previous sig in full", { chain: [origin, stampBy({ ...hopFields(origin.sig), prev: origin.sig }, "pi")] }), no("BROKEN_LINK")),
        // the call as signed, over the bytes that name ed25519, under a key that holds pi's bytes in another suite:
        // a verifier that dropped the key's suite name and verified as ed25519 would accept it
        live(callCase("a signer whose only key holds its bytes under another suite, its stamp signed as ed25519", { keyring: { ...sessionRing, pi: "pi-mldsa44" } }), no("BAD_SIGNATURE")),
        // A reader does not check a sig's length: its key's suite does, when the signature is verified.
        live(callCase("a sig of 63 bytes", { chain: [origin, { ...hop, sig: encode(decode(hop.sig).slice(0, 63)) }] }), no("BAD_SIGNATURE")),
        live(callCase("an empty sig", { chain: [origin, { ...hop, sig: "" }] }), no("BAD_SIGNATURE")),
        // The suite's own rule holds for a stamp: the genuine signature with the group order added to S is the
        // same point equation, and rule 2 refuses it.
        live(callCase("the genuine sig with the group order added to S", { chain: [origin, { ...hop, sig: plusGroupOrder(hop.sig) }] }), no("BAD_SIGNATURE")),
      ];
    })(),
    // The proof commitment (check 8b): the stamp whose rcv ends the route holds the commitment of the proof received,
    // or "" when none was. It runs after the binding and before the blocks, the peer and the nonce, so none of these
    // spends the key; without a peer it names no one, since whoever carried the request could have changed the proof.
    ...(() => {
      const callProof = policies.client.proofs[CALL_ROUTE]!;
      // one sibling replaced by another 32 bytes: it reads, and is not the proof the stamp signed for
      const oneSibling: MerkleProof = { ...callProof, siblings: [encode(sha256(utf8("another sibling"))), ...callProof.siblings.slice(1)] };
      // one direction short: it fails step 1 of the proof checks, so it does not read, and counts as none received
      const unreadable = { ...callProof, dirs: callProof.dirs.slice(1) };
      // a salt of 15 bytes: it reads (step 1), and proves nothing (step 3)
      const shortSalt: MerkleProof = { ...callProof, leafSalt: encode(decode(callProof.leafSalt).slice(0, 15)) };
      // a first sibling of 31 bytes, and a salt that is no base64url: each reads (step 1), and proves nothing (step 3)
      const shortSibling: MerkleProof = { ...callProof, siblings: [encode(decode(callProof.siblings[0]!).slice(0, 31)), ...callProof.siblings.slice(1)] };
      const badSalt: MerkleProof = { ...callProof, leafSalt: `${callProof.leafSalt}=` };
      const asJson = (proof: object) => proof as unknown as JsonValue;
      const mismatch = no("PROOF_MISMATCH");
      // A response chain of three stamps, over the mesh route: the route leaves the receiver off, so the stamp
      // before the last, the second, is the one whose rcv ends it. The third hop's key is the file's orders-next.
      const threeStamps = (firstProof: string, secondProof: string): Live => {
        const first = stampBy({ ...gatewayFields, proof: firstProof }, "gateway");
        const second = stampBy({ svc: "orders", inst: "ord-1", rid: "rid-2", ts: NOW - 500, sess: "sess-2", rcv: "payment", bind: HTTP_BIND, ext: "", proof: secondProof, prev: after(first.sig) }, "orders");
        const third = stampBy({ svc: "payment", inst: "pay-1", rid: "rid-2", ts: NOW - 200, sess: "sess-2", rcv: "caller", bind: "bind-payment-to-caller", ext: "", proof: "", prev: after(second.sig) }, "orders-next");
        return {
          name: "", chain: [first, second, third], expectedBind: "bind-payment-to-caller", ...NO_BLOCKS, policy: "mesh", proofRoute: MESH_ROUTE,
          receiver: "caller", receiverInRoute: false, peer: null, keyring: { gateway: "gateway", orders: "orders", payment: "orders-next" },
          allowedOrigins: ["gateway"], sess: "sess-2", nonceKey: nonceKey(["rid-2", "caller", "resp"]), uses: 1,
        };
      };
      const meshCommitment = committing("mesh", MESH_ROUTE);
      return [
        live(callCase("the proof dropped on the way", { proofRoute: null, keySpent: false }), mismatch),
        live(callCase("the proof dropped on the way, then the request as its signer sent it", { proofRoutes: [null, CALL_ROUTE], uses: 2, keySpent: true }), ok("pi", "pi-1", HANDED)),
        live(callCase("the proof swapped for another route's", { proofRoute: OTHER_ROUTE, keySpent: false }), mismatch),
        live(callCase("the proof swapped for another route's, then the request as its signer sent it", { proofRoutes: [OTHER_ROUTE, CALL_ROUTE], uses: 2, keySpent: true }), ok("pi", "pi-1", HANDED)),
        live(callCase("the proof altered by one sibling", { proof: asJson(oneSibling), keySpent: false }), mismatch),
        live(callCase("a stamp whose proof is empty, received with a proof", { chain: callSending(null), keySpent: false }), mismatch),
        live(callCase("a stamp whose proof is no proof's commitment, received with none", { chain: callCommitting("proof-1"), proofRoute: null, keySpent: false }), mismatch),
        live(callCase("a stamp whose proof is the proof's token, not its commitment", { chain: callCommitting(policies.client.proofTokens[CALL_ROUTE]!), keySpent: false }), mismatch),
        // with a peer the transport says who sent the request as it arrived, proof included
        live(callCase("a proof mismatch, sent by its signer", { proofRoute: null, peer: PI, keySpent: false }), no("PROOF_MISMATCH", "pi", "10.0.0.7")),
        // the order: the binding first, then the proof, then the blocks and the peer
        live(callCase("a wrong binding and a dropped proof", { expectedBind: bindMcpCall(TOOL, CALL_ID, { ...ARGS, draft: true }), proofRoute: null, keySpent: false }), no("BINDING_MISMATCH")),
        live(callCase("a dropped proof and altered blocks", { proofRoute: null, blocks: ALTERED, keySpent: false }), mismatch),
        live(callCase("a dropped proof and a wrong peer", { proofRoute: null, peer: SEARCH, keySpent: false }), no("PROOF_MISMATCH", "search", "10.0.0.9")),
        // A proof that does not read is none received: a mismatch where the stamp commits, even to its very bytes,
        // and an unproven route where the stamp holds "".
        live(callCase("a proof that does not read, its stamp committing to its bytes", { chain: callCommitting(hashOf(asJson(unreadable))), proof: asJson(unreadable), keySpent: false }), mismatch),
        live(callCase("a proof that does not read, its stamp's proof empty", { chain: callSending(null), proof: asJson(unreadable), keySpent: true }), no("PATH_NOT_ALLOWED", "pi", "pi-1")),
        // Step 1 of the proof checks reads the proof from its JCS bytes as wire bytes, as an object with exactly the
        // four members. Each of these is the call's own proof but for that, beside the stamp that commits to it.
        live(callCase(UNSORTED_PROOF_CASE, {
          proof: asJson(callProof), keySpent: false,
          proofToken: encode(utf8(`{"rootId":${canonicalize(callProof.rootId)},"dirs":${canonicalize(callProof.dirs)},"leafSalt":${canonicalize(callProof.leafSalt)},"siblings":${canonicalize(callProof.siblings)}}`)),
        }), mismatch),
        live(callCase(NOT_BASE64URL_PROOF_CASE, { proof: null, proofToken: `${policies.client.proofTokens[CALL_ROUTE]!}=`, keySpent: false }), mismatch),
        live(callCase("a proof with a fifth member, its stamp committing to the four", { proof: asJson({ ...callProof, note: "n1" }), keySpent: false }), mismatch),
        // A proof that reads and cannot prove is the signer's own: its stamp commits to it, and the route is unproven.
        live(callCase("a proof with a sibling of 31 bytes, which its stamp commits to", { chain: callCommitting(commitOf(shortSibling)), proof: asJson(shortSibling), keySpent: true }), no("PATH_NOT_ALLOWED", "pi", "pi-1")),
        live(callCase("a proof whose salt is not base64url, which its stamp commits to", { chain: callCommitting(commitOf(badSalt)), proof: asJson(badSalt), keySpent: true }), no("PATH_NOT_ALLOWED", "pi", "pi-1")),
        live(callCase("a proof with a salt of 15 bytes, which its stamp commits to", { chain: callCommitting(commitOf(shortSalt)), proof: asJson(shortSalt), keySpent: true }), no("PATH_NOT_ALLOWED", "pi", "pi-1")),
        // Only the stamp whose rcv ends the route is compared: an earlier stamp's proof is for a shorter route.
        live(
          {
            name: "an earlier stamp's proof is not compared", chain: (() => {
              const first = stampBy({ ...gatewayFields, proof: "a-shorter-route's" }, "gateway");
              return [first, ordersAfter(first)];
            })(), expectedBind: HTTP_BIND, ...NO_BLOCKS, policy: "mesh", proofRoute: MESH_ROUTE,
            receiver: "payment", receiverInRoute: true, peer: null, keyring: { gateway: "gateway", orders: "orders" }, allowedOrigins: ["gateway"],
            sess: "sess-2", nonceKey: MESH_KEY, uses: 1,
          },
          ok("orders", "ord-1", {}),
        ),
        // A response leaves the receiver off the route, so the stamp before the last commits: the entry's. The
        // response stamp's own proof is not compared, and its unproven route names no one without a peer.
        live({ ...responseCase, name: "a response whose proof was dropped", proofRoute: null, keySpent: false }, mismatch),
        live({ ...responseCase, name: "a response whose entry stamp's proof is empty", chain: responseCommitting("", ""), keySpent: false }, mismatch),
        live(
          { ...responseCase, name: "a response whose response stamp commits, its entry stamp's proof empty", chain: responseCommitting("", committing("server", SERVER_ROUTE)), keySpent: false },
          mismatch,
        ),
        live(
          { ...responseCase, name: "a response whose response stamp commits too", chain: responseCommitting(committing("server", SERVER_ROUTE), committing("server", SERVER_ROUTE)) },
          ok("github-tools", "gh-1", {}),
        ),
        live({ ...threeStamps("", meshCommitment), name: "a response chain of three stamps, only the second committing", keySpent: true }, ok("payment", "pay-1", {})),
        live({ ...threeStamps(meshCommitment, ""), name: "a response chain of three stamps, only the first committing", keySpent: false }, mismatch),
        // no stamp's rcv ends the route, so no stamp signed for the proof, whatever the one stamp holds
        live(
          {
            ...responseCase, name: "a response chain of one stamp", keySpent: false,
            chain: [stampBy({ ...entryFields, rcv: "pi", bind: respBind }, "mcp-entry")],
          },
          mismatch,
        ),
        live(
          { ...responseCase, name: "a response chain of one stamp, received with no proof", proofRoute: null, keySpent: false, chain: [stampBy({ ...entryFields, rcv: "pi", bind: respBind, proof: "" }, "mcp-entry")] },
          mismatch,
        ),
        // the entry committed to the client policy's proof, which proves nothing of the server's route
        live(
          { ...responseCase, name: "a response's unproven route, no peer", chain: responseCommitting(committing("client", CALL_ROUTE), ""), policy: "client", proofRoute: CALL_ROUTE, keySpent: true },
          no("PATH_NOT_ALLOWED"),
        ),
        live(
          {
            ...responseCase, name: "a response's unproven route, a peer", chain: responseCommitting(committing("client", CALL_ROUTE), ""), policy: "client", proofRoute: CALL_ROUTE,
            peer: { svc: "github-tools", inst: "10.0.0.8" },
          },
          no("PATH_NOT_ALLOWED", "github-tools", "10.0.0.8"),
        ),
      ];
    })(),
    // A ts out of the safe-integer range, at the low end a 64-bit reader could take for a long.
    live(callCase(TS_MIN_CASE, { chain: malformed({ ...hop, ts: -(2 ** 63) }) }), no("CHAIN_MISSING")),
    // Freshness at its bounds: the origin at the run's lifetime and 1 ms past it, and the last stamp at the call window,
    // 1 ms past it, and 1 ms ahead of it.
    live(callCase("an origin at the run's lifetime", { chain: callAt(NOW - RUN_MAX_AGE_MS, NOW - 1000) }), ok("pi", "pi-1", HANDED)),
    live(callCase("an origin 1 ms past the run's lifetime", { chain: callAt(NOW - RUN_MAX_AGE_MS - 1, NOW - 1000) }), no("EXPIRED")),
    live(callCase("a last stamp at the call window", { chain: callAt(NOW - 6000, NOW - CALL_MAX_AGE_MS) }), ok("pi", "pi-1", HANDED)),
    live(callCase("a last stamp 1 ms past the call window", { chain: callAt(NOW - 6000, NOW - CALL_MAX_AGE_MS - 1) }), no("EXPIRED")),
    live(callCase("a last stamp 1 ms ahead of the call window", { chain: callAt(NOW - 2000, NOW + CALL_MAX_AGE_MS + 1) }), no("EXPIRED")),
    // the origin's third limit: at most the call window after now, though the last stamp is within it
    live(callCase("an origin the call window ahead of now", { chain: callAt(NOW + CALL_MAX_AGE_MS, NOW) }), ok("pi", "pi-1", HANDED)),
    live(callCase("an origin 1 ms more than the call window ahead of now", { chain: callAt(NOW + CALL_MAX_AGE_MS + 1, NOW) }), no("EXPIRED")),
    // A call id is hashed content and a nonce key the verifier's own text, so one holding a noncharacter verifies.
    ...(() => {
      const callId = "call-\uFFFF";
      const bind = bindMcpCall(TOOL, callId, ARGS);
      const first = stampBy(originFields, "session");
      const chain = [first, stampBy({ ...hopFields(first.sig), bind }, "pi")];
      return [live(callCase(NONCHARACTER_CASE, { chain, expectedBind: bind, nonceKey: nonceKey([RID, callId, "req"]) }), ok("pi", "pi-1", HANDED))];
    })(),
    // The verifier's own pinned policy: checked before the stamps, and naming no one, not even a peer.
    live(callCase("at policy notAfter", { policyNotAfter: NOW }), ok("pi", "pi-1", HANDED)),
    live(callCase("policy expired", { policyNotAfter: NOW - 1 }), no("POLICY_EXPIRED")),
    live(callCase("policy expired beats bad signature, names no peer", { policyNotAfter: NOW - 1, chain: forgedCall, peer: SEARCH }), no("POLICY_EXPIRED")),
    live(callCase("policy expired beats a malformed chain", { policyNotAfter: NOW - 1, chain: [] }), no("POLICY_EXPIRED")),
    live(callCase("policy notAfter out of range", { policyNotAfter: 2 ** 53 }), no("POLICY_EXPIRED")),
    // Several keyrings and roots, each with its own window: current ones end at PINNED_NOT_AFTER, expired ones 1 ms before `now`.
    // The mesh chain is pinned under the mesh keyring and root and the second tree; `policy` names where the proof comes from.
    ...(() => {
      const EXPIRED = NOW - 1;
      const meshCase = (name: string, extra: Partial<Live>): Live => ({
        name, chain: http, expectedBind: HTTP_BIND, ...NO_BLOCKS, policy: "mesh", proofRoute: MESH_ROUTE, receiver: "payment",
        receiverInRoute: true, peer: null, keyring: { gateway: "gateway", orders: "orders" }, allowedOrigins: ["gateway"], sess: "sess-2",
        nonceKey: MESH_KEY, uses: 1, ...extra,
      });
      const ring = (keyring: Record<string, KeyName>, notAfter: number): KeyringPin => ({ keyring, notAfter });
      const rootPin = (policy: PolicyName, notAfter: number): RootPin => ({ policy, notAfter });
      const meshRing = { gateway: "gateway", orders: "orders" } as const;
      const bothRoots = [rootPin("mesh", PINNED_NOT_AFTER), rootPin("mesh-second", PINNED_NOT_AFTER)];
      // the mesh chain's second hop, signed by the rotated key
      const ordersNext = [gateway, ordersAfter(gateway, "mesh", "orders-next")];
      // the mesh chain whose second hop sent, and committed to, another policy's proof of the route
      const sending = (policy: PolicyName) => [gateway, ordersAfter(gateway, policy)];
      // an unproven route reached with the proof its last stamp committed to names that stamp's signer
      const unproven = no("PATH_NOT_ALLOWED", "orders", "ord-1");
      return [
        live(meshCase("a proof under the second pinned root", { chain: sending("mesh-second"), policy: "mesh-second", keyrings: [ring(meshRing, PINNED_NOT_AFTER)], roots: bothRoots }), ok("orders", "ord-1", {})),
        live(meshCase("a proof whose rootId is pinned nowhere", { keyrings: [ring(meshRing, PINNED_NOT_AFTER)], roots: [rootPin("mesh-second", PINNED_NOT_AFTER), rootPin("client", PINNED_NOT_AFTER)] }), unproven),
        live(meshCase("a rotated key only in the second keyring", {
          chain: ordersNext, keyrings: [ring(meshRing, PINNED_NOT_AFTER), ring({ orders: "orders-next" }, PINNED_NOT_AFTER)], roots: bothRoots,
        }), ok("orders", "ord-1", {})),
        live(meshCase("a chain whose keys come from two keyrings", {
          keyrings: [ring({ gateway: "gateway" }, PINNED_NOT_AFTER), ring({ orders: "orders" }, PINNED_NOT_AFTER)], roots: bothRoots,
        }), ok("orders", "ord-1", {})),
        live(meshCase("a proof under an expired root while another is current", {
          keyrings: [ring(meshRing, PINNED_NOT_AFTER)], roots: [rootPin("mesh", EXPIRED), rootPin("mesh-second", PINNED_NOT_AFTER)],
        }), unproven),
        live(meshCase("a key only in an expired keyring", {
          keyrings: [ring(meshRing, EXPIRED), ring({ gateway: "gateway", orders: "orders-next" }, PINNED_NOT_AFTER)], roots: bothRoots,
        }), no("BAD_SIGNATURE")),
        // a renewal keeps the rootId and the root, so the expired member and the current one are one tree
        live(meshCase("one root expired and one current", {
          keyrings: [ring(meshRing, PINNED_NOT_AFTER)], roots: [rootPin("mesh", EXPIRED), rootPin("mesh", PINNED_NOT_AFTER)],
        }), ok("orders", "ord-1", {})),
        live(meshCase("every keyring expired", {
          policyNotAfter: EXPIRED, keyrings: [ring(meshRing, EXPIRED), ring({ orders: "orders-next" }, EXPIRED)], roots: bothRoots,
        }), no("POLICY_EXPIRED")),
        live(meshCase("every root expired", {
          policyNotAfter: EXPIRED, keyrings: [ring(meshRing, PINNED_NOT_AFTER)], roots: [rootPin("mesh", EXPIRED), rootPin("mesh-second", EXPIRED)],
        }), no("POLICY_EXPIRED")),
        live(meshCase("a proof relabelled with the other pinned root's rootId", {
          chain: sending("mesh-relabelled"), policy: "mesh-relabelled", keyrings: [ring(meshRing, PINNED_NOT_AFTER)], roots: bothRoots,
        }), unproven),
      ];
    })(),
    // Blocks (check 9a): an absent token is one empty block per stamp, which a stamp committing to a block refuses;
    // every block is matched to its own stamp, and must read as a block.
    ...(() => {
      const emptyCall = callWith(["", ""]);
      return [
        live(callCase("no blocks token, every ext empty", { chain: emptyCall, ...NO_BLOCKS }), ok("pi", "pi-1", {})),
        live(callCase("no blocks token, every ext empty, at a receiver acting on example", { chain: emptyCall, blocks: null }), ok("pi", "pi-1", NO_HAND_OVER)),
        live(callCase("an array of empty blocks", { chain: emptyCall, blocks: [EMPTY, EMPTY] }), ok("pi", "pi-1", NO_HAND_OVER)),
        // the token holds JSON null, which is no array of blocks, not an absent token
        live(callCase(NULL_BLOCKS_CASE, { chain: emptyCall, blocks: null, blocksToken: tokenOf(null) }), no("EXTENSION_MISMATCH")),
        live(callCase("no blocks token where a stamp commits to a block", { blocks: null }), no("EXTENSION_MISMATCH")),
        // the empty block's commitment is "", never the hash of its JCS
        live(callCase("ext the hash of the empty block", { chain: callWith(["", hashOf(EMPTY)]), blocks: [EMPTY, EMPTY] }), no("EXTENSION_MISMATCH")),
        live(callCase("one block too few", { blocks: [ORIGIN_BLOCK] }), no("EXTENSION_MISMATCH")),
        // the missing block would be the empty block, which the last stamp commits to: still one block per stamp
        live(
          callCase("one block for two stamps, the stamp without one committing to the empty block", {
            chain: callWith([extOf(ORIGIN_BLOCK), ""]), blocks: [ORIGIN_BLOCK],
          }),
          no("EXTENSION_MISMATCH"),
        ),
        live(callCase("one block too many", { blocks: [ORIGIN_BLOCK, HOP_BLOCK, EMPTY] }), no("EXTENSION_MISMATCH")),
        live(callCase("the two blocks swapped", { blocks: [HOP_BLOCK, ORIGIN_BLOCK] }), no("EXTENSION_MISMATCH")),
        // the base blocks' JCS bytes after a space: the hashes would match, but the token is not canonical bytes
        live(callCase(UNREADABLE_BLOCKS_CASE, { blocks: null, blocksToken: encode(utf8(" " + canonicalize(BLOCKS))) }), no("EXTENSION_MISMATCH")),
        // signed over its JCS, so only the block schema refuses it
        ...(() => {
          const extra = { ...HOP_BLOCK, note: "n1" };
          const chain = callWith([extOf(ORIGIN_BLOCK), hashOf(extra)]);
          return [live(callCase(EXTRA_MEMBER_CASE, { chain, blocks: [ORIGIN_BLOCK, extra] }), no("EXTENSION_MISMATCH"))];
        })(),
      ];
    })(),
    // The names (checks 9b and 9c), and what is handed over on OK.
    live(blocksCase("a name the allowed list does not hold, in items", [ORIGIN_BLOCK, WITH_INFLUENCE], { allowedExtensions: EXAMPLE }), no("EXTENSION_NOT_ALLOWED")),
    live(blocksCase("a name the allowed list does not hold, only in the first block's requires", [ORIGIN_REQUIRES, HOP_BLOCK], { allowedExtensions: EXAMPLE }), no("EXTENSION_NOT_ALLOWED")),
    live(blocksCase("a name not allowed by a list, with no list: carried, not handed over", [ORIGIN_BLOCK, WITH_INFLUENCE]), ok("pi", "pi-1", HANDED)),
    live(blocksCase("the caller requires an extension the receiver does not act on", [ORIGIN_BLOCK, HOP_REQUIRES]), no("EXTENSION_REQUIRED")),
    live(blocksCase("an earlier block requires it, the caller's does not", [ORIGIN_REQUIRES, HOP_BLOCK]), ok("pi", "pi-1", HANDED)),
    live(blocksCase("the caller requires constructor", [ORIGIN_BLOCK, { items: { example: HOP_ITEMS }, requires: ["constructor"] }]), no("EXTENSION_REQUIRED")),
    live(callCase("the receiver acts on constructor, no block lists it", { actsOn: ["constructor"] }), ok("pi", "pi-1", { constructor: entries(["session", null], ["pi", null]) })),
    live(
      blocksCase("a block lists constructor", [ORIGIN_BLOCK, { items: { constructor: CONSTRUCTOR_ITEMS }, requires: [] }], { actsOn: ["constructor"] }),
      ok("pi", "pi-1", { constructor: entries(["session", null], ["pi", CONSTRUCTOR_ITEMS]) }),
    ),
    live(
      blocksCase("a block lists constructor, the allowed list does not", [ORIGIN_BLOCK, { items: { constructor: CONSTRUCTOR_ITEMS }, requires: [] }], { allowedExtensions: EXAMPLE }),
      no("EXTENSION_NOT_ALLOWED"),
    ),
    live(
      blocksCase("a block that only requires example, at a receiver that acts on it", [ORIGIN_BLOCK, { items: {}, requires: ["example"] }]),
      ok("pi", "pi-1", { example: entries(["session", []], ["pi", null]) }),
    ),
    live(
      blocksCase("a block naming example and influence, at a receiver acting on both", [ORIGIN_BLOCK, WITH_INFLUENCE], { actsOn: ["example", "influence"] }),
      ok("pi", "pi-1", { ...HANDED, influence: entries(["session", null], ["pi", [{ note: "i1" }]]) }),
    ),
    // The order among checks 8 to 10.
    live(callCase("a wrong binding and altered blocks", { expectedBind: bindMcpCall(TOOL, CALL_ID, { ...ARGS, draft: true }), blocks: ALTERED }), no("BINDING_MISMATCH")),
    live(callCase("altered blocks and a name not allowed", { blocks: [ORIGIN_BLOCK, WITH_INFLUENCE], allowedExtensions: EXAMPLE }), no("EXTENSION_MISMATCH")),
    live(blocksCase("a name not allowed and a requirement not met", [ORIGIN_BLOCK, HOP_REQUIRES], { allowedExtensions: EXAMPLE }), no("EXTENSION_NOT_ALLOWED")),
    live(blocksCase("a requirement not met and a wrong peer", [ORIGIN_BLOCK, HOP_REQUIRES], { peer: SEARCH }), no("EXTENSION_REQUIRED", "search", "10.0.0.9")),
    live(callCase("a block mismatch and a wrong peer", { blocks: ALTERED, peer: SEARCH }), no("EXTENSION_MISMATCH", "search", "10.0.0.9")),
    // The nonce: a request sent again by another peer spends nothing, so its signer's own sending after it verifies;
    // a key is spent before the route is checked.
    live(callCase("sent by another peer, then by its signer", { peers: [SEARCH, PI], uses: 2 }), ok("pi", "10.0.0.7", HANDED)),
    live(callCase("sent by another peer, then twice by its signer", { peers: [SEARCH, PI, PI], uses: 3 }), no("REPLAY", "pi", "10.0.0.7")),
    live(callCase("no proof, twice", { chain: callSending(null), proofRoute: null, uses: 2 }), no("REPLAY")),
  ];

  /** An offline case; the recorded time defaults to the last stamp's, the prompt to the run's, and `seen` to none. */
  type Offline = CaseInputs & {
    recordedTs?: { last: number } | null; prompt?: string; seen?: string[]; limits?: null; rid?: string; keyrings?: KeyringPin[]; roots?: RootPin[];
  };
  const offlineCase = (c: Offline, expected: Expected) => {
    // recordedTs null: the record has no time; limits null: neither age limit is configured, so the live defaults apply
    const recordedTs = c.recordedTs === undefined ? { last: c.chain[c.chain.length - 1]!.ts } : c.recordedTs;
    const callMaxAgeMs = c.limits === null ? null : CALL_MAX_AGE_MS;
    const runMaxAgeMs = c.limits === null ? null : RUN_MAX_AGE_MS;
    const prompt = c.prompt ?? PROMPT;
    const seen = c.seen ?? [];
    const chainToken = chainTokenOf(c.name, c.chain);
    const blocksToken = blocksTokenOf(c);
    const proofToken = c.proof === undefined ? undefined : c.proofToken ?? tokenOf(c.proof);
    const spent = new Set(seen);
    const result = verifyChainOffline(
      {
        chain: chainToken, expectedBind: c.expectedBind, blocks: blocksToken, proof: proofToken ?? proofTokenOf(c),
        receiver: c.receiver, receiverInRoute: c.receiverInRoute, rid: c.rid ?? RID, recordedTs: (recordedTs ?? undefined) as never, prompt,
      },
      {
        // one keyring and one root, each with no window, unless the case pins several (a member without notAfter has none)
        keyrings: c.keyrings === undefined ? [{ keys: resolveKeyring(c.keyring), notAfter: Infinity }]
          : c.keyrings.map((k) => ({ keys: resolveKeyring(k.keyring), notAfter: k.notAfter ?? Infinity })),
        roots: c.roots === undefined ? [{ root: rootOf(c.policy), rootId: policies[c.policy].rootId, notAfter: Infinity }]
          : c.roots.map((r) => ({ root: rootOf(r.policy), rootId: policies[r.policy].rootId, notAfter: r.notAfter ?? Infinity })), allowedOrigins: c.allowedOrigins, sess: c.sess,
        nonceKey: c.nonceKey, seen: spent, callMaxAgeMs: callMaxAgeMs ?? undefined, runMaxAgeMs: runMaxAgeMs ?? undefined,
        extensions: settingsOf(c),
      },
    );
    check(`offline ${c.name}`, outcomeOf(result), expected);
    if (c.keySpent !== undefined) check(`offline ${c.name} spends its key`, spent.has(c.nonceKey), c.keySpent);
    const {
      name, chain, expectedBind, blocks, actsOn, allowedExtensions, policy: p, proofRoute, receiver, receiverInRoute, keyring, allowedOrigins,
      sess, nonceKey: key,
    } = c;
    return {
      name, chain, chainToken, expectedBind, blocks, blocksToken, actsOn, allowedExtensions, policy: p, proofRoute,
      ...(c.proof === undefined ? {} : { proof: c.proof, proofToken }), receiver,
      receiverInRoute, ...(c.keyrings === undefined ? { keyring } : { keyrings: c.keyrings }), ...(c.roots === undefined ? {} : { roots: c.roots }),
      allowedOrigins, sess, nonceKey: key, seen, callMaxAgeMs,
      runMaxAgeMs, rid: c.rid ?? RID, recordedTs, prompt, ...(c.keySpent === undefined ? {} : { keySpent: c.keySpent }), expected,
    };
  };
  const offline = [
    offlineCase({ name: "recorded call", ...clientCall }, ok("pi", "pi-1", HANDED)),
    offlineCase({ name: "a stamp whose v is 3", ...clientCall, chain: wrongVersionCall }, no("CHAIN_MISSING")),
    offlineCase({ name: "a stamp whose v is 4", ...clientCall, chain: versionFourCall }, no("CHAIN_MISSING")),
    // Check 8b runs offline as it does live, on the proof recorded with the chain, and before the record's key is spent.
    offlineCase({ name: "recorded with no proof, its stamp committing to one", ...clientCall, proofRoute: null, keySpent: false }, no("PROOF_MISMATCH")),
    offlineCase({ name: "recorded with another route's proof", ...clientCall, proofRoute: OTHER_ROUTE, keySpent: false }, no("PROOF_MISMATCH")),
    offlineCase({ name: "recorded with a proof, its stamp's proof empty", ...clientCall, chain: callSending(null), keySpent: false }, no("PROOF_MISMATCH")),
    offlineCase({ name: "a dropped proof and an item altered", ...clientCall, proofRoute: null, blocks: ALTERED, keySpent: false }, no("PROOF_MISMATCH")),
    // an unproven route, reached with the proof the last stamp committed to, names its signer, as live with no peer
    offlineCase({ name: "another route's proof, which its stamp commits to", ...clientCall, chain: callSending(OTHER_ROUTE), proofRoute: OTHER_ROUTE, keySpent: true }, no("PATH_NOT_ALLOWED", "pi", "pi-1")),
    offlineCase({ name: "no proof, its stamp's proof empty", ...clientCall, chain: callSending(null), proofRoute: null, keySpent: true }, no("PATH_NOT_ALLOWED", "pi", "pi-1")),
    offlineCase({ name: "receiver chain broken", ...clientCall, chain: strayCall }, no("BINDING_MISMATCH")),
    offlineCase({ name: "recorded time differs", ...clientCall, recordedTs: { last: hop.ts + 1 } }, no("TIME_MISMATCH")),
    offlineCase({ name: "expired", ...clientCall, chain: staleCall }, no("EXPIRED")),
    offlineCase({ name: "no recorded time", ...clientCall, recordedTs: null }, no("TIME_MISMATCH")),
    offlineCase({ name: "no age limits, at the run window", ...clientCall, chain: windowCall(RUN_MAX_AGE_MS), limits: null }, ok("pi", "pi-1", HANDED)),
    offlineCase({ name: "no age limits, 1 ms past the run window", ...clientCall, chain: windowCall(RUN_MAX_AGE_MS + 1), limits: null }, no("EXPIRED")),
    offlineCase({ name: "no age limits, at the call window", ...clientCall, chain: windowCall(-CALL_MAX_AGE_MS), limits: null }, ok("pi", "pi-1", HANDED)),
    offlineCase({ name: "no age limits, 1 ms past the call window", ...clientCall, chain: windowCall(-CALL_MAX_AGE_MS - 1), limits: null }, no("EXPIRED")),
    offlineCase({ name: "prompt differs", ...clientCall, prompt: "open a PR for issue #43" }, no("PROMPT_MISMATCH")),
    offlineCase({ name: "replay in the record set", ...clientCall, seen: [clientCall.nonceKey] }, no("REPLAY")),
    // Blocks offline: 9a, and 9b with a list of the verifier's own; 9c is live only.
    offlineCase({ name: "an item altered", ...clientCall, blocks: ALTERED }, no("EXTENSION_MISMATCH")),
    offlineCase(
      { name: "a name the allowed list does not hold", ...clientCall, chain: callOver([ORIGIN_BLOCK, WITH_INFLUENCE]), blocks: [ORIGIN_BLOCK, WITH_INFLUENCE], allowedExtensions: EXAMPLE },
      no("EXTENSION_NOT_ALLOWED"),
    ),
    offlineCase(
      { name: "a name not allowed by a list, with no list", ...clientCall, chain: callOver([ORIGIN_BLOCK, WITH_INFLUENCE]), blocks: [ORIGIN_BLOCK, WITH_INFLUENCE] },
      ok("pi", "pi-1", HANDED),
    ),
    offlineCase(
      { name: "the caller requires an extension the verifier does not act on", ...clientCall, chain: callOver([ORIGIN_BLOCK, HOP_REQUIRES]), blocks: [ORIGIN_BLOCK, HOP_REQUIRES], actsOn: [] },
      ok("pi", "pi-1", {}),
    ),
    // a proof that fails step 1 of the proof checks is none received, offline as live
    offlineCase(
      { name: NOT_BASE64URL_PROOF_CASE, ...clientCall, proof: null, proofToken: `${policies.client.proofTokens[CALL_ROUTE]!}=`, keySpent: false },
      no("PROOF_MISMATCH"),
    ),
    // A chain whose receiver is off the route, as a response's is: the stamp before the last, whose rcv ends the
    // route, is the one check 8b reads, and the last stamp's own proof is not compared. Offline the first stamp binds
    // the run's prompt, so this server chain starts from it.
    ...(() => {
      const responseRun = (entryProof: string): Stamp[] => {
        const first = stampBy({ ...entryFields, bind: bindPrompt(PROMPT), proof: entryProof }, "mcp-entry");
        return [first, stampBy({ ...toolsFields, prev: after(first.sig) }, "github-tools")];
      };
      const responseOffline = (name: string, entryProof: string, keySpent: boolean): Offline => ({
        name, chain: responseRun(entryProof), expectedBind: respBind, ...NO_BLOCKS, policy: "server", proofRoute: SERVER_ROUTE, receiver: "pi",
        receiverInRoute: false, keyring: { "mcp-entry": "mcp-entry", "github-tools": "github-tools" }, allowedOrigins: ["mcp-entry"], sess: SESS,
        nonceKey: nonceKey([RID, CALL_ID, "resp"]), keySpent,
      });
      return [
        offlineCase(responseOffline("a response chain recorded with a proof, its entry stamp's proof empty", "", false), no("PROOF_MISMATCH")),
        offlineCase(responseOffline("a response chain whose entry stamp commits to the proof recorded", committing("server", SERVER_ROUTE), true), ok("github-tools", "gh-1", {})),
      ];
    })(),
    // Several roots, each with its own window; the record's time is its last stamp's. The mesh run starts from the prompt.
    ...(() => {
      const origin2 = stampBy({ ...gatewayFields, rid: RID, bind: bindPrompt(PROMPT) }, "gateway");
      // every case here receives the second tree's proof, which the second hop committed to
      const meshRun = [origin2, stampBy({ svc: "orders", inst: "ord-1", rid: RID, ts: NOW - 500, sess: "sess-2", rcv: "payment", bind: HTTP_BIND, ext: "", proof: committing("mesh-second", MESH_ROUTE), prev: after(origin2.sig) }, "orders")];
      const recorded = meshRun[1]!.ts;
      const meshOffline = (name: string, roots: RootPin[], policy: PolicyName): Offline => ({
        name, chain: meshRun, expectedBind: HTTP_BIND, ...NO_BLOCKS, policy, proofRoute: MESH_ROUTE, receiver: "payment",
        receiverInRoute: true, keyring: { gateway: "gateway", orders: "orders" }, allowedOrigins: ["gateway"], sess: "sess-2",
        nonceKey: nonceKey([RID, "orders", "payment", "req"]), roots,
      });
      return [
        // the first root's window ends 1 ms before the record, the second has none
        offlineCase(meshOffline("a record within only the second root's window", [{ policy: "mesh", notAfter: recorded - 1 }, { policy: "mesh-second" }], "mesh-second"), ok("orders", "ord-1", {})),
        offlineCase(meshOffline("a record past every root's window", [{ policy: "mesh", notAfter: recorded - 1 }, { policy: "mesh-second", notAfter: recorded - 1 }], "mesh-second"), no("POLICY_EXPIRED")),
        // windows are judged at the record's time, and a window ending at it still counts
        offlineCase(meshOffline("a record at the second root's notAfter", [{ policy: "mesh", notAfter: recorded - 1 }, { policy: "mesh-second", notAfter: recorded }], "mesh-second"), ok("orders", "ord-1", {})),
        offlineCase({
          ...meshOffline("a record past every keyring's window", [{ policy: "mesh-second" }], "mesh-second"),
          keyrings: [{ keyring: { gateway: "gateway" }, notAfter: recorded - 1 }, { keyring: { orders: "orders" }, notAfter: recorded - 1 }],
        }, no("POLICY_EXPIRED")),
        // offline check 0 runs before the chain is read
        offlineCase({
          ...meshOffline("a record past every root's window, its chain malformed", [{ policy: "mesh", notAfter: recorded - 1 }, { policy: "mesh-second", notAfter: recorded - 1 }], "mesh-second"),
          chain: [], recordedTs: { last: recorded },
        }, no("POLICY_EXPIRED")),
      ];
    })(),
  ];

  const signatures = [
    { fields: originFields, key: "session" },
    { fields: hopFields(origin.sig), key: "pi" },
    { fields: toolsFields, key: "github-tools" },
  ].map((c) => {
    // the key's own Ed25519 signature over the signed bytes, made outside the SDK's signer
    const sig = rawSign(keys[c.key as KeyName].priv, signingBytes({ v: 5, ...c.fields }, ED25519));
    check(`signature by ${c.key}`, sig, [origin, hop, tools].find((s) => s.svc === c.fields.svc)!.sig);
    return { ...c, sig };
  });

  // prev: the link a stamp holds to the one before it, for two of the signatures above and for a signature of a
  // length no suite here gives: 2,484 bytes, byte i being i mod 256.
  const LONG_SIG = encode(Uint8Array.from({ length: 2484 }, (_, i) => i % 256));
  const prev = [origin.sig, hop.sig, LONG_SIG].map((sig) => ({ sig, prev: after(sig) }));
  check("the hop's prev is the origin's", hop.prev, prev[0]!.prev);

  // What the policy key signs offline, a keyring and a root, each carrying notAfter, which its signed bytes include.
  // signingBytes is null when `signed` has no notAfter, or one that is not an integer in [0, 2^53 - 1]: nothing
  // signs either, and a reader refuses both, so their signature is never consulted; `current` gives isCurrent's
  // answer at each `at`. The case without notAfter is signed over the bytes the other fields alone would give, so a
  // reader that took the missing window for none would find it verifies.
  //
  // The cross-prefix cases (a root signature offered as a keyring signature, and the other way round) are not the
  // domain-separation guarantee: the two signed bodies differ, so those signatures would fail even without the
  // prefixes. What pins the prefixes is each case's literal `signingBytes`, which both replays rebuild by hand.
  //
  // Each case's `policyKey` names the pinned key it is checked under, and its `signingBytes` are those a signature
  // under that key covers, the key's suite named in them. A case under a pin in a suite no implementation builds is
  // signed by the vector key whose bytes the pin holds, over exactly those bytes, and does not verify: nothing is
  // accepted under a key that cannot be used.
  //
  // Each case carries its `file`, which a replay reads, and its answers are the file's: a file that does not read
  // never verifies, has no signed bytes and is never current. Two cases tie the readers together on how a notAfter
  // is read: one of 2^53, and one whose file writes it 1798761600000.0 (FRACTION_CASE), the integer its signature is
  // over; each reader refuses both.
  const DAY_MS = 86_400_000;
  const currentAt = (o: object, ats: number[]) => ats.map((at) => ({ at, current: isCurrent(o, at) }));
  const ringServices = { session: "session", pi: "pi" } as const;
  const ringPolicy = keys["client-policy"].pub;
  const newRing = (notAfter: number) => signKeyring(resolveKeyring(ringServices), ringPolicy, keys["client-policy"].priv, notAfter);
  const rootPolicy = policies.client;
  const newRoot = (notAfter: number, signer: KeyName = "client-policy") => signRoot(decode(rootPolicy.root), rootPolicy.rootId, keys[signer].priv, notAfter);
  // Signed by the client policy key over each object's other fields alone: version 5's signed bytes of the object
  // with no notAfter, the prefix, the suite line and the JCS of the members left. A verifier whose signed bytes
  // left notAfter out would find each verifies.
  const clientPolicyPriv = keys["client-policy"].priv;
  const unwindowedRing = { policy: ringPolicy, services: resolveKeyring(ringServices), sig: rawSign(clientPolicyPriv, utf8("paztport-keyring\ned25519\n" + canonicalize({ policy: ringPolicy, services: resolveKeyring(ringServices) }))) };
  const unwindowedRoot = { rootId: rootPolicy.rootId, root: rootPolicy.root, sig: rawSign(clientPolicyPriv, utf8("paztport-root\ned25519\n" + canonicalize({ root: rootPolicy.root, rootId: rootPolicy.rootId }))) };
  const keyringFormCase = (
    name: string, signed: SignedKeyring, verifies: boolean, ats?: number[], services: Record<string, AnyKeyName> = ringServices,
    policyKey: AnyKeyName = "client-policy",
  ) => {
    const pin = keyTextOfName(policyKey);
    const file = fileOf(name, signed);
    const read = readOr(() => readKeyringFile(utf8(file)));
    if (read !== undefined) check(`keyring ${name} file`, { ...read, services: { ...read.services } }, signed);
    check(`keyring ${name}`, read !== undefined && verifyKeyring(read, pin), verifies);
    // the bytes a signature under the policy key the keyring names covers
    const bytes = read === undefined ? null : keyringSigningBytes(read.policy, read.services, read.notAfter, suiteOf(read.policy));
    if (verifies) check(`keyring ${name} re-signed`, signKeyring(signed.services, signed.policy, clientPolicyPriv, signed.notAfter).sig, signed.sig);
    const current = ats === undefined ? {} : { current: currentAt(read ?? {}, ats) };
    const signedBytes = bytes === null ? null : encode(bytes);
    const sig = signed.sig;
    return { name, policyKey, services, signingBytes: signedBytes, sig, signed, file, verifies, ...current };
  };
  /** A keyring over `services` naming `policy`, signed by the client policy key over the bytes that name `suite`. */
  const ringOver = (services: Record<string, AnyKeyName>, policy: string, suite: string): SignedKeyring => {
    const resolved = resolveKeyring(services);
    return { policy, services: resolved, sig: rawSign(clientPolicyPriv, keyringSigningBytes(policy, resolved, POLICY_NOT_AFTER, suite)), notAfter: POLICY_NOT_AFTER };
  };
  const mldsaRingServices = { session: "session", pi: "pi-mldsa44" } as const;
  const shortRingServices = { session: "session", pi: "pi-short" } as const;
  const bareRingServices = { session: "session", pi: "bare" } as const;
  const tamperedServices = { session: "session", pi: "gateway" } as const;
  // A keyring genuinely signed over a service name that is not a route node. signKeyring refuses it, so the signature is made over
  // keyringSigningBytes directly: only the name rule, never the signature, refuses what is signed here.
  const badNameServices = { "a/b": "session", pi: "pi" } as const;
  const signedOverBadName = (notAfter: number): SignedKeyring => {
    const resolved = resolveKeyring(badNameServices);
    return { policy: ringPolicy, services: resolved, sig: rawSign(clientPolicyPriv, keyringSigningBytes(ringPolicy, resolved, notAfter, ED25519)), notAfter };
  };
  const keyring = [
    keyringFormCase("signed", newRing(POLICY_NOT_AFTER), true, [POLICY_NOT_AFTER, POLICY_NOT_AFTER + 1]),
    keyringFormCase("tampered service key", { ...newRing(POLICY_NOT_AFTER), services: resolveKeyring(tamperedServices) }, false, undefined, tamperedServices),
    keyringFormCase("largest notAfter", newRing(Number.MAX_SAFE_INTEGER), true, [Number.MAX_SAFE_INTEGER]),
    keyringFormCase("tampered notAfter", { ...newRing(POLICY_NOT_AFTER), notAfter: POLICY_NOT_AFTER + 1 }, false),
    keyringFormCase("no notAfter", unwindowedRing as unknown as SignedKeyring, false, [0, POLICY_NOT_AFTER]),
    keyringFormCase("notAfter added to a signature made without one", { ...unwindowedRing, notAfter: POLICY_NOT_AFTER }, false),
    keyringFormCase("notAfter not an integer", { ...newRing(POLICY_NOT_AFTER), notAfter: 1.5 }, false),
    keyringFormCase("root signature as a keyring signature", { ...newRing(POLICY_NOT_AFTER), sig: newRoot(POLICY_NOT_AFTER).sig }, false),
    keyringFormCase("notAfter 2^53", { ...newRing(POLICY_NOT_AFTER), notAfter: 2 ** 53 }, false),
    keyringFormCase(FRACTION_CASE, newRing(POLICY_NOT_AFTER), false, [POLICY_NOT_AFTER, POLICY_NOT_AFTER + 1]),
    keyringFormCase(NOT_A_NODE_CASE, signedOverBadName(POLICY_NOT_AFTER), false, undefined, badNameServices),
    // Key texts (wire.md, Suites): a keyring reads by its keys' grammar alone, and keeps a key it cannot use.
    keyringFormCase("a service key in a suite no implementation builds", ringOver(mldsaRingServices, ringPolicy, ED25519), true, undefined, mldsaRingServices),
    keyringFormCase("a service key whose ed25519 bytes are not a key", ringOver(shortRingServices, ringPolicy, ED25519), true, undefined, shortRingServices),
    // signed over the malformed key, so only the key's grammar refuses it
    keyringFormCase("a malformed service key", ringOver(bareRingServices, ringPolicy, ED25519), false, undefined, bareRingServices),
    keyringFormCase("a signature over version 4's bytes, with no suite line", {
      ...newRing(POLICY_NOT_AFTER),
      sig: rawSign(clientPolicyPriv, utf8("paztport-keyring\n" + canonicalize({ notAfter: POLICY_NOT_AFTER, policy: ringPolicy, services: resolveKeyring(ringServices) }))),
    }, false),
    keyringFormCase(
      "under a pin in a suite no implementation builds", ringOver(ringServices, otherKeys["client-policy-mldsa44"], UNBUILT_SUITE), false, undefined,
      ringServices, "client-policy-mldsa44",
    ),
    // the same keyring, signed over the bytes that name ed25519: a verifier that dropped the pin's suite name and
    // verified as ed25519 would accept it
    keyringFormCase(
      "under a pin in a suite no implementation builds, signed as ed25519", ringOver(ringServices, otherKeys["client-policy-mldsa44"], ED25519), false,
      undefined, ringServices, "client-policy-mldsa44",
    ),
    // the genuine keyring, which names the ed25519 policy key, under the pin holding that key's bytes in another
    // suite: a verifier that compared the keyring's policy key with its pin as bytes would verify it
    keyringFormCase(
      "the signed keyring, under a pin in a suite no implementation builds", newRing(POLICY_NOT_AFTER), false, undefined, ringServices,
      "client-policy-mldsa44",
    ),
    // signed over the malformed policy key, so only the key's grammar refuses it
    keyringFormCase(
      "a malformed policy key", ringOver(ringServices, otherKeys["client-policy-bare"], ED25519), false, undefined, ringServices, "client-policy-bare",
    ),
  ];

  // The client policy's signed root, under the client-policy pin; `policy` names the tree.
  const rootCase = (name: string, signed: SignedRoot, verifies: boolean, ats?: number[], policyKey: AnyKeyName = "client-policy") => {
    const pin = keyTextOfName(policyKey);
    const file = fileOf(name, signed);
    const read = readOr(() => readRootFile(utf8(file)));
    if (read !== undefined) check(`root ${name} file`, read, signed);
    check(`root ${name}`, read !== undefined && verifyRoot(read, pin), verifies);
    const bytes = read === undefined ? null : rootSigningBytes(read.rootId, read.root, read.notAfter, suiteOf(pin));
    if (verifies) check(`root ${name} re-signed`, signRoot(decode(signed.root), signed.rootId, clientPolicyPriv, signed.notAfter).sig, signed.sig);
    const current = ats === undefined ? {} : { current: currentAt(read ?? {}, ats) };
    const signedBytes = bytes === null ? null : encode(bytes);
    return { name, policyKey, policy: "client", signingBytes: signedBytes, signed, file, verifies, ...current };
  };
  /** The client policy's root with the client policy key's signature over `bytes`, which the SDK's signer does not write. */
  const rootSignedOver = (bytes: Uint8Array): SignedRoot =>
    ({ rootId: rootPolicy.rootId, root: rootPolicy.root, sig: rawSign(clientPolicyPriv, bytes), notAfter: POLICY_NOT_AFTER });
  const renewed = signRenewedRoot(newRoot(POLICY_NOT_AFTER), POLICY_NOT_AFTER + DAY_MS, keys["client-policy"].priv);
  check("root renewed keeps the tree", [renewed.rootId, renewed.root], [rootPolicy.rootId, rootPolicy.root]);
  check("root renewed is the tree signed afresh", renewed, newRoot(POLICY_NOT_AFTER + DAY_MS));
  const signedRoots = [
    rootCase("signed", newRoot(POLICY_NOT_AFTER), true, [POLICY_NOT_AFTER, POLICY_NOT_AFTER + 1]),
    rootCase("largest notAfter", newRoot(Number.MAX_SAFE_INTEGER), true, [Number.MAX_SAFE_INTEGER]),
    rootCase("renewed", renewed, true, [POLICY_NOT_AFTER + DAY_MS, POLICY_NOT_AFTER + DAY_MS + 1]),
    rootCase("tampered notAfter", { ...newRoot(POLICY_NOT_AFTER), notAfter: POLICY_NOT_AFTER + 1 }, false),
    rootCase("no notAfter", unwindowedRoot as unknown as SignedRoot, false, [0, POLICY_NOT_AFTER]),
    rootCase("notAfter added to a signature made without one", { ...unwindowedRoot, notAfter: POLICY_NOT_AFTER }, false),
    rootCase("notAfter not an integer", { ...newRoot(POLICY_NOT_AFTER), notAfter: 1.5 }, false),
    rootCase("signed by another policy key", newRoot(POLICY_NOT_AFTER, "server-policy"), false),
    rootCase("keyring signature as a root signature", { ...newRoot(POLICY_NOT_AFTER), sig: newRing(POLICY_NOT_AFTER).sig }, false),
    rootCase("notAfter 2^53", { ...newRoot(POLICY_NOT_AFTER), notAfter: 2 ** 53 }, false),
    rootCase(FRACTION_CASE, newRoot(POLICY_NOT_AFTER), false, [POLICY_NOT_AFTER, POLICY_NOT_AFTER + 1]),
    rootCase(
      "a signature over version 4's bytes, with no suite line",
      rootSignedOver(utf8("paztport-root\n" + canonicalize({ notAfter: POLICY_NOT_AFTER, root: rootPolicy.root, rootId: rootPolicy.rootId }))), false,
    ),
    rootCase(
      "under a pin in a suite no implementation builds",
      rootSignedOver(rootSigningBytes(rootPolicy.rootId, rootPolicy.root, POLICY_NOT_AFTER, UNBUILT_SUITE)), false, undefined, "client-policy-mldsa44",
    ),
    // the genuine root, signed over the bytes that name ed25519: a verifier that dropped the pin's suite name and
    // verified as ed25519 would accept it
    rootCase("the signed root, under a pin in a suite no implementation builds", newRoot(POLICY_NOT_AFTER), false, undefined, "client-policy-mldsa44"),
  ];

  // The server's reply certificate for mcp-entry, and forms of it that must not verify under the server pin.
  const CERT_NOT_AFTER = 1_798_761_600_000;
  const issueCert = (policy: KeyName, notAfter: number, signer: KeyName): ReplyCert =>
    signReplyCert(keys[policy].pub, "mcp-entry", keys["mcp-entry"].pub, notAfter, keys[signer].priv);
  const certCase = (name: string, signer: KeyName, cert: ReplyCert, verifies: boolean, pin: AnyKeyName = "server-policy") => {
    const file = fileOf(name, cert);
    const read = readOr(() => readReplyCertFile(utf8(file)));
    if (read !== undefined) check(`reply certificate ${name} file`, read, cert);
    const verified = read !== undefined && verifyReplyCert(read, keyTextOfName(pin));
    check(`reply certificate ${name}`, verified, verifies);
    // the bytes a signature under the policy key the certificate names covers
    const bytes = read && encode(replyCertSigningBytes(read.policy, read.svc, read.key, read.notAfter, suiteOf(read.policy)));
    const signedBytes = bytes ?? null;
    return { name, signer, pin, cert, file, signingBytes: signedBytes, verifies };
  };
  /** A certificate for mcp-entry naming `policy` and `key`, signed by the server policy key over the bytes that name `suite`. */
  const certOver = (policy: string, key: string, suite: string): ReplyCert => ({
    policy, svc: "mcp-entry", key, notAfter: CERT_NOT_AFTER,
    sig: rawSign(keys["server-policy"].priv, replyCertSigningBytes(policy, "mcp-entry", key, CERT_NOT_AFTER, suite)),
  });
  const serverPolicyPub = keys["server-policy"].pub;
  const signedCert = issueCert("server-policy", CERT_NOT_AFTER, "server-policy");
  const otherPolicyCert = issueCert("client-policy", CERT_NOT_AFTER, "client-policy");
  check("reply certificate under its own policy key", verifyReplyCert(otherPolicyCert, keys["client-policy"].pub), true);
  const replyCert = [
    certCase("signed", "server-policy", signedCert, true),
    certCase("tampered notAfter", "server-policy", { ...signedCert, notAfter: CERT_NOT_AFTER + 1 }, false),
    certCase("signed by another policy key", "client-policy", issueCert("server-policy", CERT_NOT_AFTER, "client-policy"), false),
    certCase("names another policy key", "client-policy", otherPolicyCert, false),
    certCase("an extra field", "server-policy", { ...signedCert, note: "not signed" } as ReplyCert, false),
    certCase("largest notAfter", "server-policy", issueCert("server-policy", Number.MAX_SAFE_INTEGER, "server-policy"), true),
    // Key texts: a certificate reads by its keys' grammar alone, and verifies under no pin that cannot be used.
    certCase("a certified key in a suite no implementation builds", "server-policy", certOver(serverPolicyPub, otherKeys["pi-mldsa44"], ED25519), true),
    // signed over the malformed key, so only the key's grammar refuses it
    certCase("a malformed certified key", "server-policy", certOver(serverPolicyPub, otherKeys.bare, ED25519), false),
    certCase("a malformed policy key", "server-policy", certOver(bytesTextOf(serverPolicyPub), keys["mcp-entry"].pub, ED25519), false),
    certCase(
      "under a pin in a suite no implementation builds", "server-policy",
      certOver(otherKeys["server-policy-mldsa44"], keys["mcp-entry"].pub, UNBUILT_SUITE), false, "server-policy-mldsa44",
    ),
    // the same certificate, signed over the bytes that name ed25519: a verifier that dropped the pin's suite name
    // and verified as ed25519 would accept it
    certCase(
      "under a pin in a suite no implementation builds, signed as ed25519", "server-policy",
      certOver(otherKeys["server-policy-mldsa44"], keys["mcp-entry"].pub, ED25519), false, "server-policy-mldsa44",
    ),
    // the genuine certificate, which names the ed25519 policy key, under the pin holding that key's bytes in another
    // suite: a verifier that compared the certificate's policy key with its pin as bytes would verify it
    certCase("the signed certificate, under a pin in a suite no implementation builds", "server-policy", signedCert, false, "server-policy-mldsa44"),
    certCase("a signature over version 4's bytes, with no suite line", "server-policy", {
      ...signedCert,
      sig: rawSign(keys["server-policy"].priv, utf8("paztport-reply-cert\n" + canonicalize({ key: signedCert.key, notAfter: signedCert.notAfter, policy: signedCert.policy, svc: signedCert.svc }))),
    }, false),
  ];

  // Session replies under the server pin: the entry-key form, signed by mcp-entry's key under its certificate and
  // the signed server keyring, the policy-key form, and replies that must fail. Both sides' roots and keyrings are
  // valid until LIVE_NOT_AFTER, far past every case's `now`; the request
  // carries the client keyring's window as clientKeyringNotAfter, and an entry-key reply the server's as
  // serverKeyringNotAfter.
  const LIVE_NOT_AFTER = 4_102_444_800_000;
  const nonce16 = (label: string) => encode(sha256(utf8("paztport-v3-vector-nonce:" + label)).slice(0, 16));
  const clientRoot = signRoot(decode(policies.client.root), policies.client.rootId, keys["client-policy"].priv, LIVE_NOT_AFTER);
  const clientRing = signKeyring(resolveKeyring(ringServices), ringPolicy, keys["client-policy"].priv, LIVE_NOT_AFTER);
  const request: SessionRequest = {
    clientRoot, clientPolicyKey: ringPolicy, clientKeyring: clientRing.services,
    clientKeyringSig: clientRing.sig, clientKeyringNotAfter: LIVE_NOT_AFTER, nonce: nonce16("client"),
  };
  const SERVER_NONCE = nonce16("server");
  const serverRoot = signRoot(decode(policies.server.root), policies.server.rootId, keys["server-policy"].priv, LIVE_NOT_AFTER);
  const serverRing = signKeyring(
    resolveKeyring({ "mcp-entry": "mcp-entry", "github-tools": "github-tools" }), keys["server-policy"].pub, keys["server-policy"].priv, LIVE_NOT_AFTER,
  );
  const serverRingServices = resolveKeyring({ "mcp-entry": "mcp-entry", "github-tools": "github-tools" });
  const serverRootUntil = (notAfter: number) => signRoot(decode(policies.server.root), policies.server.rootId, keys["server-policy"].priv, notAfter);
  const serverRingUntil = (notAfter: number) => signKeyring(serverRingServices, keys["server-policy"].pub, keys["server-policy"].priv, notAfter);
  // The server keyring signed over a name that is not a route node (signKeyring refuses it), in an otherwise valid entry-key reply.
  const badNameReply = () => {
    const services = { ...serverRingServices, "a/b": keys["github-tools"].pub };
    const sig = rawSign(keys["server-policy"].priv, keyringSigningBytes(keys["server-policy"].pub, services, LIVE_NOT_AFTER, ED25519));
    return reply("mcp-entry", { serverKeyring: services, serverKeyringSig: sig });
  };
  /** A reply signed over whatever it holds: the crafted cases carry values the SDK's signer refuses to write. */
  const signAnyReply = (body: Record<string, unknown>, priv: string, suite: string | null = ED25519): SessionReply => {
    // a null suite is version 4's bytes: the prefix, then the reply, with no suite line
    const line = suite === null ? "" : `${suite}\n`;
    return { ...body, sig: rawSign(priv, utf8(`paztport-session-reply\n${line}` + canonicalize(body))) } as unknown as SessionReply;
  };
  const certFor = (svc: string, key: KeyName, signer: KeyName = "server-policy") =>
    signReplyCert(keys["server-policy"].pub, svc, keys[key].pub, CERT_NOT_AFTER, keys[signer].priv);
  const entryCert = certFor("mcp-entry", "mcp-entry");
  /** `sig`, 64 bytes of base64url, with a bit set among its last character's unused four: text no canonical encoder writes. */
  const nonCanonical = (sig: string): string => {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const text = sig.slice(0, -1) + alphabet[alphabet.indexOf(sig.at(-1)!) + 1];
    check("a sig that is not canonical base64url", readOr(() => decode(text)), undefined);
    return text;
  };
  const sessFor = (root: { sig: string } | null) => deriveSessionId(clientRoot.sig, root?.sig ?? null, request.nonce, SERVER_NONCE, request);
  /** A reply in the entry-key form by default; `drop` leaves fields out, and `signer` signs it. */
  const reply = (signer: KeyName, o: Record<string, unknown> = {}, drop: string[] = [], suite: string | null = ED25519): Record<string, unknown> => {
    // a null serverRoot is a reply with no server root, which an unsafe reply may be
    const root = (Object.hasOwn(o, "serverRoot") ? o.serverRoot : serverRoot) as { sig: string } | null;
    const body: Record<string, unknown> = {
      serverRoot: root, serverPolicyKey: keys["server-policy"].pub, serverKeyring: serverRing.services, serverKeyringSig: serverRing.sig,
      serverKeyringNotAfter: LIVE_NOT_AFTER, serverReplyCert: entryCert, nonce: SERVER_NONCE,
      // a case whose root gives no session id sets its own
      sess: Object.hasOwn(o, "sess") ? o.sess : sessFor(root), status: "attested", disabled: [],
      extensions: [], ...o,
    };
    for (const f of drop) delete body[f];
    const signed = signAnyReply(body, keys[signer].priv, suite) as unknown as Record<string, unknown>;
    // the SDK's own bytes for a reply are the ones signed here by hand
    if (suite === ED25519) {
      const { sig: _sig, ...unsigned } = signed;
      const own = readOr(() => sessionReplySigningBytes(unsigned as unknown as SessionReply, ED25519));
      if (own !== undefined) check("a reply's signed bytes", Buffer.from(own).toString("utf8"), "paztport-session-reply\ned25519\n" + canonicalize(unsigned));
    }
    return signed;
  };
  // The keyring's signature and its window travel together: neither is in the policy-key form.
  const NO_RING_SIG = ["serverKeyringSig", "serverKeyringNotAfter"];
  const POLICY_KEY_FORM = [...NO_RING_SIG, "serverReplyCert"];
  const sessionReplyCase = (
    name: string, raw: Record<string, unknown>, expected: ReplyCheck,
    o: { pin?: AnyKeyName; serverEntry?: string; now?: number; requires?: string[] } = {},
  ) => {
    const pin = o.pin ?? "server-policy";
    const serverEntry = o.serverEntry ?? "mcp-entry";
    const now = o.now ?? NOW;
    const requestToken = tokenOf(request);
    const replyToken = tokenOf(raw);
    const read = readSessionRequest(requestToken);
    const got = checkSessionReply(replyToken, read, keyTextOfName(pin), serverEntry, now, o.requires);
    check(`session reply ${name}`, got, expected);
    // Offline the same reply opened an attested session exactly when steps 1 to 4 pass: step 5 is live only.
    const attested = isAttestedSession(read, replyToken, keyTextOfName(pin), serverEntry, now);
    check(`session reply ${name}, offline`, attested, expected === "ATTESTED" || expected === "EXTENSION_REQUIRED");
    const requires = o.requires === undefined ? {} : { requires: o.requires };
    return { name, request, requestToken, reply: raw, replyToken, pin, serverEntry, now, ...requires, expected };
  };
  const attackerRing = { ...serverRing.services, "mcp-entry": keys.orders.pub };
  const { notAfter: _serverRootWindow, ...serverRootWindowDropped } = serverRoot;
  const sessionReply = [
    sessionReplyCase("entry-key form attested", reply("mcp-entry"), "ATTESTED"),
    sessionReplyCase("entry-key form unsafe", reply("mcp-entry", { status: "unsafe", disabled: [TOOL] }), "UNSAFE"),
    sessionReplyCase("policy-key form attested", reply("server-policy", {}, POLICY_KEY_FORM), "ATTESTED"),
    sessionReplyCase("at notAfter", reply("mcp-entry"), "ATTESTED", { now: CERT_NOT_AFTER }),
    sessionReplyCase("one ms after notAfter", reply("mcp-entry"), "BAD_SIGNATURE", { now: CERT_NOT_AFTER + 1 }),
    sessionReplyCase("certificate for another service", reply("github-tools", { serverReplyCert: certFor("github-tools", "github-tools") }), "BAD_SIGNATURE"),
    sessionReplyCase("certificate key not the keyring's entry key", reply("orders", { serverReplyCert: certFor("mcp-entry", "orders") }), "BAD_SIGNATURE"),
    sessionReplyCase("certificate signed by another policy key", reply("mcp-entry", { serverReplyCert: certFor("mcp-entry", "mcp-entry", "client-policy") }), "BAD_SIGNATURE"),
    sessionReplyCase("signed by another service", reply("github-tools"), "BAD_SIGNATURE"),
    sessionReplyCase("keyring altered after signing", reply("mcp-entry", { serverKeyring: { ...serverRing.services, "github-tools": keys.orders.pub } }), "BAD_SIGNATURE"),
    sessionReplyCase(
      "keyring signed by another policy key",
      reply("mcp-entry", { serverKeyringSig: rawSign(keys["client-policy"].priv, keyringSigningBytes(keys["server-policy"].pub, serverRing.services, LIVE_NOT_AFTER, ED25519)) }),
      "BAD_SIGNATURE",
    ),
    sessionReplyCase(
      "entry absent from keyring",
      (() => {
        const ring = signKeyring(resolveKeyring({ "github-tools": "github-tools" }), keys["server-policy"].pub, keys["server-policy"].priv, LIVE_NOT_AFTER);
        return reply("mcp-entry", { serverKeyring: ring.services, serverKeyringSig: ring.sig });
      })(),
      "BAD_SIGNATURE",
    ),
    sessionReplyCase("keyring signature without certificate", reply("mcp-entry", {}, ["serverReplyCert"]), "BAD_SIGNATURE"),
    sessionReplyCase("certificate without keyring signature", reply("mcp-entry", {}, NO_RING_SIG), "BAD_SIGNATURE"),
    // The form is decided by which fields are present, never by which key verifies.
    sessionReplyCase("keyring signature without certificate, signed by the policy key", reply("server-policy", {}, ["serverReplyCert"]), "BAD_SIGNATURE"),
    sessionReplyCase("certificate without keyring signature, signed by the policy key", reply("server-policy", {}, NO_RING_SIG), "BAD_SIGNATURE"),
    sessionReplyCase("neither field, signed by the keyring's entry key", reply("orders", { serverKeyring: attackerRing }, POLICY_KEY_FORM), "BAD_SIGNATURE"),
    sessionReplyCase(
      "server root signed by the entry key",
      reply("mcp-entry", { serverRoot: signRoot(decode(policies.server.root), policies.server.rootId, keys["mcp-entry"].priv, LIVE_NOT_AFTER) }),
      "BAD_SIGNATURE",
    ),
    sessionReplyCase("serverKeyringSig empty", reply("mcp-entry", { serverKeyringSig: "" }), "BAD_SIGNATURE"),
    sessionReplyCase("serverKeyringSig null", reply("mcp-entry", { serverKeyringSig: null }), "MALFORMED_REPLY"),
    sessionReplyCase("serverReplyCert null", reply("mcp-entry", { serverReplyCert: null }), "MALFORMED_REPLY"),
    sessionReplyCase("notAfter not an integer", reply("mcp-entry", { serverReplyCert: { ...entryCert, notAfter: 1.5 } }), "MALFORMED_REPLY"),
    sessionReplyCase(
      "a member the reply does not have",
      reply("github-tools", { serverEntry: "github-tools", serverReplyCert: certFor("github-tools", "github-tools") }),
      "MALFORMED_REPLY",
    ),
    sessionReplyCase("pin mismatch", reply("mcp-entry"), "PIN_MISMATCH", { pin: "client-policy" }),
    // The server keyring's window is covered by the policy key's keyring signature, not by the entry key's.
    sessionReplyCase("serverKeyringNotAfter moved", reply("mcp-entry", { serverKeyringNotAfter: LIVE_NOT_AFTER + 1 }), "BAD_SIGNATURE"),
    sessionReplyCase("serverKeyringNotAfter dropped", reply("mcp-entry", {}, ["serverKeyringNotAfter"]), "MALFORMED_REPLY"),
    sessionReplyCase("serverKeyringNotAfter not an integer", reply("mcp-entry", { serverKeyringNotAfter: "x" }), "MALFORMED_REPLY"),
    sessionReplyCase("serverKeyringNotAfter null", reply("mcp-entry", { serverKeyringNotAfter: null }), "MALFORMED_REPLY"),
    sessionReplyCase("server root notAfter moved", reply("mcp-entry", { serverRoot: { ...serverRoot, notAfter: LIVE_NOT_AFTER + 1 } }), "BAD_SIGNATURE"),
    sessionReplyCase("server root notAfter not an integer", reply("mcp-entry", { serverRoot: { ...serverRoot, notAfter: 1.5 } }), "MALFORMED_REPLY"),
    sessionReplyCase("server root notAfter dropped", reply("mcp-entry", { serverRoot: serverRootWindowDropped }), "MALFORMED_REPLY"),
    // The client judges the server's root, in either form and either status, and in the entry-key form its keyring:
    // each must be current at `now`.
    sessionReplyCase("server root at notAfter", reply("mcp-entry", { serverRoot: serverRootUntil(NOW) }), "ATTESTED"),
    sessionReplyCase("server root expired", reply("mcp-entry", { serverRoot: serverRootUntil(NOW - 1) }), "BAD_SIGNATURE"),
    sessionReplyCase("server root expired, policy-key form", reply("server-policy", { serverRoot: serverRootUntil(NOW - 1) }, POLICY_KEY_FORM), "BAD_SIGNATURE"),
    sessionReplyCase("server root expired, unsafe", reply("mcp-entry", { serverRoot: serverRootUntil(NOW - 1), status: "unsafe", disabled: [TOOL] }), "BAD_SIGNATURE"),
    // Current by its moved window and re-signed by the entry key, so only the root's own signature refuses it.
    sessionReplyCase(
      "expired server root's notAfter moved past now, re-signed by the entry key",
      reply("mcp-entry", { serverRoot: { ...serverRootUntil(NOW - 1), notAfter: LIVE_NOT_AFTER } }),
      "BAD_SIGNATURE",
    ),
    sessionReplyCase("server keyring at notAfter", reply("mcp-entry", { serverKeyringSig: serverRingUntil(NOW).sig, serverKeyringNotAfter: NOW }), "ATTESTED"),
    sessionReplyCase("server keyring expired", reply("mcp-entry", { serverKeyringSig: serverRingUntil(NOW - 1).sig, serverKeyringNotAfter: NOW - 1 }), "BAD_SIGNATURE"),
    // A keyring window with no keyring signature: the policy-key form's keyring is signed only through the reply.
    sessionReplyCase("serverKeyringNotAfter in the policy-key form", reply("server-policy", {}, ["serverKeyringSig", "serverReplyCert"]), "BAD_SIGNATURE"),
    // Signed over the bad name by the server policy key, and the reply by the entry key: only the name rule refuses it.
    sessionReplyCase(NOT_A_NODE_CASE, badNameReply(), "MALFORMED_REPLY"),
    // The extensions the server acts on: signed, and read as extension names, sorted, none twice.
    sessionReplyCase("extensions missing", reply("mcp-entry", {}, ["extensions"]), "MALFORMED_REPLY"),
    sessionReplyCase("extensions null", reply("mcp-entry", { extensions: null }), "MALFORMED_REPLY"),
    sessionReplyCase("extensions unsorted", reply("mcp-entry", { extensions: ["influence", "example"] }), "MALFORMED_REPLY"),
    sessionReplyCase("extensions naming one twice", reply("mcp-entry", { extensions: ["example", "example"] }), "MALFORMED_REPLY"),
    sessionReplyCase("extensions naming Example", reply("mcp-entry", { extensions: ["Example"] }), "MALFORMED_REPLY"),
    sessionReplyCase("extensions not an array", reply("mcp-entry", { extensions: "example" }), "MALFORMED_REPLY"),
    sessionReplyCase("extensions changed after signing", { ...reply("mcp-entry", { extensions: ["influence"] }), extensions: [] }, "BAD_SIGNATURE"),
    // Step 5: an attested reply lists every extension the client requires; it comes after the status (step 4) and
    // after the pin (step 2).
    sessionReplyCase("attested, listing what the client requires", reply("mcp-entry", { extensions: ["influence"] }), "ATTESTED", { requires: ["influence"] }),
    sessionReplyCase(
      "attested, listing more than the client requires", reply("mcp-entry", { extensions: ["example", "influence"] }), "ATTESTED", { requires: ["influence"] },
    ),
    sessionReplyCase("attested, listing nothing the client requires", reply("mcp-entry"), "EXTENSION_REQUIRED", { requires: ["influence"] }),
    sessionReplyCase(
      "attested, listing one of two the client requires", reply("mcp-entry", { extensions: ["influence"] }), "EXTENSION_REQUIRED",
      { requires: ["example", "influence"] },
    ),
    sessionReplyCase(
      "unsafe, listing what the client requires", reply("mcp-entry", { status: "unsafe", disabled: [TOOL], extensions: ["influence"] }), "UNSAFE",
      { requires: ["influence"] },
    ),
    sessionReplyCase("another key's reply, to a client with a requirement", reply("mcp-entry"), "PIN_MISMATCH", { pin: "client-policy", requires: ["influence"] }),
    // Steps 1 and 3 come before step 5 too: each reply lists nothing, so checking the requirement early would give
    // EXTENSION_REQUIRED.
    sessionReplyCase(
      "the server's root expired, to a client with a requirement", reply("mcp-entry", { serverRoot: serverRootUntil(NOW - 1) }), "BAD_SIGNATURE",
      { requires: ["influence"] },
    ),
    sessionReplyCase("extensions missing, to a client with a requirement", reply("mcp-entry", {}, ["extensions"]), "MALFORMED_REPLY", { requires: ["influence"] }),
    // Key texts and suites: a reply reads by its keys' grammar alone, its signed bytes name the signing key's suite,
    // and nothing verifies under a pin that cannot be used.
    sessionReplyCase("a malformed serverPolicyKey", reply("mcp-entry", { serverPolicyKey: bytesTextOf(serverPolicyPub) }), "MALFORMED_REPLY"),
    ...(() => {
      // each keyring signed by the server policy key over what it holds, so only the key's grammar decides
      const ringWith = (key: string) => {
        const services = { ...serverRingServices, orders: key };
        return { serverKeyring: services, serverKeyringSig: rawSign(keys["server-policy"].priv, keyringSigningBytes(serverPolicyPub, services, LIVE_NOT_AFTER, ED25519)) };
      };
      return [
        sessionReplyCase("a malformed serverKeyring value", reply("mcp-entry", ringWith(otherKeys.bare)), "MALFORMED_REPLY"),
        sessionReplyCase("a serverKeyring value in a suite no implementation builds", reply("mcp-entry", ringWith(otherKeys["pi-mldsa44"])), "ATTESTED"),
      ];
    })(),
    sessionReplyCase("signed over version 4's bytes, with no suite line", reply("mcp-entry", {}, [], null), "BAD_SIGNATURE"),
    // the pin holds the server policy key's own bytes under another suite's name, and that key signed the bytes naming it
    // and that key signed the reply's root over the bytes naming it too, so nothing else is wrong with the reply
    sessionReplyCase(
      "under a pin in a suite no implementation builds",
      reply("server-policy", {
        serverPolicyKey: otherKeys["server-policy-mldsa44"],
        serverRoot: {
          rootId: policies.server.rootId, root: policies.server.root, notAfter: LIVE_NOT_AFTER,
          sig: rawSign(keys["server-policy"].priv, rootSigningBytes(policies.server.rootId, policies.server.root, LIVE_NOT_AFTER, UNBUILT_SUITE)),
        },
      }, POLICY_KEY_FORM, UNBUILT_SUITE), "BAD_SIGNATURE",
      { pin: "server-policy-mldsa44" },
    ),
    // the genuine root, and the reply signed over the bytes that name ed25519: a verifier that dropped the pin's
    // suite name and verified as ed25519 would accept both
    sessionReplyCase(
      "under a pin in a suite no implementation builds, signed as ed25519",
      reply("server-policy", { serverPolicyKey: otherKeys["server-policy-mldsa44"] }, POLICY_KEY_FORM, ED25519), "BAD_SIGNATURE",
      { pin: "server-policy-mldsa44" },
    ),
    // The genuine reply, which names the server's ed25519 policy key, to a client whose pin holds that key's bytes
    // under another suite's name: a key is its text, so the reply's policy key is not the pin (step 2). A client that
    // compared the two as bytes and then verified under the reply's key would attest it.
    sessionReplyCase(
      "the genuine reply, under a pin holding its policy key's bytes in another suite", reply("mcp-entry"), "PIN_MISMATCH",
      { pin: "server-policy-mldsa44" },
    ),
    // The two cases before it also carry a server root, which fails under that pin on its own. An unsafe reply may hold
    // no server root, and then the reply's own sig is all that is checked under the pin: under the server policy
    // key in its own suite it is an unsafe session, and under the relabelled pin it does not verify, whichever
    // suite's line the key signed over. A verifier that took the pin's bytes as an Ed25519 key would answer UNSAFE.
    sessionReplyCase(
      "policy-key form unsafe, with no server root",
      reply("server-policy", { serverRoot: null, status: "unsafe", disabled: [TOOL] }, POLICY_KEY_FORM), "UNSAFE",
    ),
    sessionReplyCase(
      "with no server root, under a pin in a suite no implementation builds",
      reply(
        "server-policy", { serverPolicyKey: otherKeys["server-policy-mldsa44"], serverRoot: null, status: "unsafe", disabled: [TOOL] },
        POLICY_KEY_FORM, UNBUILT_SUITE,
      ),
      "BAD_SIGNATURE", { pin: "server-policy-mldsa44" },
    ),
    sessionReplyCase(
      "with no server root, under a pin in a suite no implementation builds, signed as ed25519",
      reply(
        "server-policy", { serverPolicyKey: otherKeys["server-policy-mldsa44"], serverRoot: null, status: "unsafe", disabled: [TOOL] },
        POLICY_KEY_FORM, ED25519,
      ),
      "BAD_SIGNATURE", { pin: "server-policy-mldsa44" },
    ),
    // The entry-key form: the keyring and the certificate hold mcp-entry's own key bytes under another suite's name,
    // each signed by the server policy key over what it holds, and the root is the genuine one, so the pinned key
    // vouches for everything. Only the reply's sig, which is checked under the certified key, cannot verify.
    ...(() => {
      const entryKey = `${UNBUILT_SUITE}.${bytesTextOf(keys["mcp-entry"].pub)}`;
      const services = { ...serverRingServices, "mcp-entry": entryKey };
      const certified = {
        serverKeyring: services,
        serverKeyringSig: rawSign(keys["server-policy"].priv, keyringSigningBytes(serverPolicyPub, services, LIVE_NOT_AFTER, ED25519)),
        serverReplyCert: certOver(serverPolicyPub, entryKey, ED25519),
      };
      check("the relabelled entry key's certificate verifies under the pin", verifyReplyCert(certified.serverReplyCert, serverPolicyPub), true);
      return [
        sessionReplyCase("a certified entry key in a suite no implementation builds", reply("mcp-entry", certified, [], UNBUILT_SUITE), "BAD_SIGNATURE"),
        sessionReplyCase(
          "a certified entry key in a suite no implementation builds, signed as ed25519", reply("mcp-entry", certified, [], ED25519), "BAD_SIGNATURE",
        ),
      ];
    })(),
    // The keyring and the certificate name the entry key's bytes under different suites, each signed by the server
    // policy key over what it holds, and the entry key signed the reply over the bytes naming ed25519. A key is its
    // text, so the certificate's key is not the keyring's entry key. A client that compared the two as bytes would
    // attest one of the pair: the first if it then verified the reply under the keyring's key, the second if under
    // the certificate's.
    ...(() => {
      const relabelled = `${UNBUILT_SUITE}.${bytesTextOf(keys["mcp-entry"].pub)}`;
      const cert = certOver(serverPolicyPub, relabelled, ED25519);
      check("the certificate for the entry key's bytes under another suite verifies under the pin", verifyReplyCert(cert, serverPolicyPub), true);
      const services = { ...serverRingServices, "mcp-entry": relabelled };
      const ring = {
        serverKeyring: services,
        serverKeyringSig: rawSign(keys["server-policy"].priv, keyringSigningBytes(serverPolicyPub, services, LIVE_NOT_AFTER, ED25519)),
      };
      return [
        sessionReplyCase(
          "a certificate holding the keyring's entry key bytes under another suite", reply("mcp-entry", { serverReplyCert: cert }), "BAD_SIGNATURE",
        ),
        sessionReplyCase("a keyring holding the certificate's key bytes under another suite", reply("mcp-entry", ring), "BAD_SIGNATURE"),
      ];
    })(),
    // a certificate reads by its keys' grammar; each is signed over the malformed key, so only the grammar refuses it
    sessionReplyCase("a certificate whose key is malformed", reply("mcp-entry", { serverReplyCert: certOver(serverPolicyPub, otherKeys.bare, ED25519) }), "MALFORMED_REPLY"),
    sessionReplyCase(
      "a certificate whose policy is malformed",
      reply("mcp-entry", { serverReplyCert: certOver(bytesTextOf(serverPolicyPub), keys["mcp-entry"].pub, ED25519) }), "MALFORMED_REPLY",
    ),
    // a nonce that is not 16 bytes gives no session id, so the reply's sess is not the one the client derives
    sessionReplyCase(
      "a nonce of 15 bytes", reply("mcp-entry", { nonce: encode(decode(SERVER_NONCE).slice(0, 15)), sess: sessFor(serverRoot) }), "BAD_SIGNATURE",
    ),
    // A server root's sig of the wrong length has a session id and does not verify; one that is not canonical
    // base64url has no session id. Both fail at step 3.
    sessionReplyCase("a server root signature of 63 bytes", reply("mcp-entry", { serverRoot: { ...serverRoot, sig: encode(decode(serverRoot.sig).slice(0, 63)) } }), "BAD_SIGNATURE"),
    sessionReplyCase(
      "a server root sig that is not canonical base64url",
      reply("mcp-entry", { serverRoot: { ...serverRoot, sig: nonCanonical(serverRoot.sig) }, sess: sessFor(serverRoot) }), "BAD_SIGNATURE",
    ),
  ];

  // What a client that requires extensions may do in the session its handshake left it (sessions.md, A client that
  // requires extensions): only an attested reply listing every one lets it call under its requirement, and only its
  // switch lets it go on without.
  const requirementCase = (
    name: string, outcome: ReplyCheck | null, listed: string[], requires: string[], continueWithout: boolean,
    expected: { calls: boolean; requires: string[] },
  ) => {
    const got = callsAfter(outcome, listed, requirement(requires, continueWithout));
    check(`session requirement ${name}`, got, expected);
    return { name, check: outcome, listed, requires, continueWithout, expected };
  };
  const NO_CALLS = { calls: false, requires: [] };
  const CALLS = { calls: true, requires: [] };
  const BOTH = ["influence", "example"];
  const sessionRequirement = [
    requirementCase("no requirement, after a failed handshake", null, [], [], false, CALLS),
    requirementCase("no requirement, after an unsafe reply", "UNSAFE", [], [], false, CALLS),
    requirementCase("attested, listing every one", "ATTESTED", ["example", "influence"], BOTH, false, { calls: true, requires: ["example", "influence"] }),
    requirementCase("attested, listing every one, with the switch", "ATTESTED", ["example", "influence"], BOTH, true, { calls: true, requires: ["example", "influence"] }),
    requirementCase("a reply listing one of two", "EXTENSION_REQUIRED", ["example"], BOTH, false, NO_CALLS),
    requirementCase("a reply listing one of two, with the switch", "EXTENSION_REQUIRED", ["example"], BOTH, true, { calls: true, requires: ["example"] }),
    // An unsafe session, whether the reply said so or the handshake failed: no calls, unless the switch is set, and
    // then calls carry no requires, whatever an unsafe reply listed.
    ...([
      ["an unsafe reply", "UNSAFE", ["influence"]],
      ["a malformed reply", "MALFORMED_REPLY", []],
      ["a reply under another key", "PIN_MISMATCH", ["influence"]],
      ["a reply whose signature fails", "BAD_SIGNATURE", ["influence"]],
      ["a JSON-RPC error or a timeout", null, []],
      // a server with no Paztport is an unsafe session for the requirement (sessions.md, A client that requires
      // extensions)
      ["a Method not found answer (-32601)", null, []],
    ] as [string, ReplyCheck | null, string[]][]).flatMap(([what, outcome, listed]) => [
      requirementCase(what, outcome, listed, ["influence"], false, NO_CALLS),
      requirementCase(`${what}, with the switch`, outcome, listed, ["influence"], true, CALLS),
    ]),
  ];

  // The server's status for a request, against its own root and keyring and the client keys it pinned, at `now`:
  // attested only when every root and keyring on both sides is current. The client's material
  // is judged only once its signature verifies, so a moved window fails as a signature.
  const clientRootUntil = (notAfter: number) => signRoot(decode(policies.client.root), policies.client.rootId, keys["client-policy"].priv, notAfter);
  const withClientRing = (ring: SignedKeyring): SessionRequest => {
    const { clientKeyringNotAfter: _window, ...rest } = request;
    return { ...rest, clientKeyringSig: ring.sig, clientKeyringNotAfter: ring.notAfter };
  };
  const statusCase = (
    name: string,
    o: { request?: SessionRequest; serverRoot?: SignedRoot; serverKeyring?: SignedKeyring; pinned?: AnyKeyName[]; now?: number },
    expected: "attested" | "unsafe",
  ) => {
    const req = o.request ?? request;
    const root = o.serverRoot ?? serverRoot;
    const ring = o.serverKeyring ?? serverRing;
    const pinned = o.pinned ?? ["client-policy"];
    const now = o.now ?? NOW;
    const serverRootFile = printFile(root);
    const serverKeyringFile = printFile(ring);
    const ownRoot = readRootFile(utf8(serverRootFile));
    const ownRing = readKeyringFile(utf8(serverKeyringFile));
    const pins = pinned.map(keyTextOfName);
    const requestToken = tokenOf(req);
    const req1 = readSessionRequest(requestToken);
    const got = sessionStatus(req1, ownRoot, ownRing.notAfter, keys["server-policy"].pub, pins, now);
    check(`session status ${name}`, got, expected);
    return {
      name, request: req, requestToken, serverRoot: root, serverRootFile, serverKeyring: ring, serverKeyringFile,
      serverPolicyKey: "server-policy", pinned, now, expected,
    };
  };
  const sessionStatusCases = [
    statusCase("attested", {}, "attested"),
    statusCase("client key not pinned", { pinned: ["server-policy"] }, "unsafe"),
    statusCase("client root at notAfter", { request: { ...request, clientRoot: clientRootUntil(NOW) } }, "attested"),
    statusCase("client root expired", { request: { ...request, clientRoot: clientRootUntil(NOW - 1) } }, "unsafe"),
    statusCase("expired client root's notAfter moved past now", { request: { ...request, clientRoot: { ...clientRootUntil(NOW - 1), notAfter: LIVE_NOT_AFTER } } }, "unsafe"),
    statusCase("client keyring at notAfter", { request: withClientRing(newRing(NOW)) }, "attested"),
    statusCase("client keyring expired", { request: withClientRing(newRing(NOW - 1)) }, "unsafe"),
    statusCase("expired client keyring's clientKeyringNotAfter moved past now", { request: { ...withClientRing(newRing(NOW - 1)), clientKeyringNotAfter: LIVE_NOT_AFTER } }, "unsafe"),
    statusCase("server root and keyring at notAfter", { serverRoot: serverRootUntil(NOW), serverKeyring: serverRingUntil(NOW) }, "attested"),
    statusCase("server root expired", { serverRoot: serverRootUntil(NOW - 1) }, "unsafe"),
    statusCase("server keyring expired", { serverKeyring: serverRingUntil(NOW - 1) }, "unsafe"),
    // No part of the handshake looks at a root signature's length: the request opens a session, and the root does not verify.
    statusCase("a client root signature of 63 bytes", { request: { ...request, clientRoot: { ...clientRoot, sig: encode(decode(clientRoot.sig).slice(0, 63)) } } }, "unsafe"),
    // The pinned key holds the client policy key's own bytes under another suite's name, and that key signed the
    // root and the keyring over the bytes naming it: nothing verifies under a key the server cannot use.
    ...(() => {
      const policy = otherKeys["client-policy-mldsa44"];
      const { root, rootId } = policies.client;
      const services = resolveKeyring(ringServices);
      const underMldsa: SessionRequest = {
        clientRoot: { rootId, root, notAfter: LIVE_NOT_AFTER, sig: rawSign(clientPolicyPriv, rootSigningBytes(rootId, root, LIVE_NOT_AFTER, UNBUILT_SUITE)) },
        clientPolicyKey: policy, clientKeyring: services,
        clientKeyringSig: rawSign(clientPolicyPriv, keyringSigningBytes(policy, services, LIVE_NOT_AFTER, UNBUILT_SUITE)),
        clientKeyringNotAfter: LIVE_NOT_AFTER, nonce: nonce16("client"),
      };
      // the genuine root, and the keyring signed over the bytes that name ed25519: a server that dropped the pinned
      // key's suite name and verified as ed25519 would attest it
      const signedAsEd25519: SessionRequest = {
        ...underMldsa, clientRoot,
        clientKeyringSig: rawSign(clientPolicyPriv, keyringSigningBytes(policy, services, LIVE_NOT_AFTER, ED25519)),
      };
      // the pinned key is ed25519 over 43 bytes, one short of the client policy key
      const short = otherKeys["client-policy-short"];
      const underShort: SessionRequest = {
        ...underMldsa, clientRoot, clientPolicyKey: short,
        clientKeyringSig: rawSign(clientPolicyPriv, keyringSigningBytes(short, services, LIVE_NOT_AFTER, ED25519)),
      };
      return [
        statusCase("a pinned client policy key in a suite no implementation builds", { request: underMldsa, pinned: ["client-policy-mldsa44"] }, "unsafe"),
        statusCase("a pinned client policy key in a suite no implementation builds, signed as ed25519", { request: signedAsEd25519, pinned: ["client-policy-mldsa44"] }, "unsafe"),
        statusCase("a pinned client policy key whose ed25519 bytes are not a key", { request: underShort, pinned: ["client-policy-short"] }, "unsafe"),
        // the genuine request, whose clientPolicyKey is the ed25519 key: the server pinned the same bytes under
        // another suite's name, and a key is its text, so it pinned another key
        statusCase("a pinned client policy key holding the request's key bytes under another suite", { pinned: ["client-policy-mldsa44"] }, "unsafe"),
      ];
    })(),
  ];

  // The server's reading of a request body: a request without a usable `clientKeyringSig`, or whose keyring or root
  // has no notAfter, is malformed (JSON-RPC -32602, HTTP 400 INVALID_PARAMS), never an unsafe session.
  const wireRequest = JSON.parse(JSON.stringify(request)) as Record<string, unknown>;
  const { clientKeyringSig: _unsigned, ...withoutSig } = wireRequest;
  const { clientKeyringNotAfter: _ringWindow, ...withoutRingWindow } = wireRequest;
  const { notAfter: _rootWindow, ...unwindowedClientRoot } = wireRequest.clientRoot as Record<string, unknown>;
  const badNameRing = signedOverBadName(LIVE_NOT_AFTER);
  const badNameRequest = { ...wireRequest, clientKeyring: badNameRing.services, clientKeyringSig: badNameRing.sig };
  /** The request with `key` as one more service's key in its keyring, which the client policy key signed over it. */
  const requestWithKey = (key: string): Record<string, unknown> => {
    const services = { ...resolveKeyring(ringServices), orders: key };
    return {
      ...wireRequest, clientKeyring: services,
      clientKeyringSig: rawSign(clientPolicyPriv, keyringSigningBytes(ringPolicy, services, LIVE_NOT_AFTER, ED25519)),
    };
  };
  const sessionRequestCase = (name: string, body: Record<string, unknown>, expected: "OK" | "MALFORMED" | "NO_SESSION") => {
    const requestToken = tokenOf(body);
    let got: "OK" | "MALFORMED" | "NO_SESSION";
    try {
      got = opensSession(readSessionRequest(requestToken)) ? "OK" : "NO_SESSION";
    } catch {
      got = "MALFORMED";
    }
    check(`session request ${name}`, got, expected);
    return { name, request: body, requestToken, expected };
  };
  const sessionRequestCases = [
    sessionRequestCase("well formed", wireRequest, "OK"),
    sessionRequestCase("no keyring signature", withoutSig, "MALFORMED"),
    sessionRequestCase("keyring signature null", { ...withoutSig, clientKeyringSig: null }, "MALFORMED"),
    sessionRequestCase("keyring signature empty", { ...withoutSig, clientKeyringSig: "" }, "MALFORMED"),
    sessionRequestCase("keyring signature a number", { ...withoutSig, clientKeyringSig: 7 }, "MALFORMED"),
    sessionRequestCase("no keyring notAfter", withoutRingWindow, "MALFORMED"),
    sessionRequestCase("client root without notAfter", { ...wireRequest, clientRoot: unwindowedClientRoot }, "MALFORMED"),
    // Signed over the bad name, so only the name rule refuses it, and before any signature is checked.
    sessionRequestCase(NOT_A_NODE_CASE, badNameRequest, "MALFORMED"),
    // Key texts: a request reads by its keys' grammar alone. Each keyring is signed over what it holds.
    sessionRequestCase("a malformed clientPolicyKey", { ...wireRequest, clientPolicyKey: bytesTextOf(ringPolicy) }, "MALFORMED"),
    sessionRequestCase("a malformed clientKeyring value", requestWithKey(otherKeys.bare), "MALFORMED"),
    sessionRequestCase("a clientKeyring value in a suite no implementation builds", requestWithKey(otherKeys["pi-mldsa44"]), "OK"),
    sessionRequestCase("a clientPolicyKey in a suite no implementation builds", { ...wireRequest, clientPolicyKey: otherKeys["client-policy-mldsa44"] }, "OK"),
    // A request that reads and opens no session: there is no session id for it.
    sessionRequestCase("a nonce of 15 bytes", { ...wireRequest, nonce: encode(decode(request.nonce).slice(0, 15)) }, "NO_SESSION"),
    sessionRequestCase("a client root sig that is not canonical base64url", { ...wireRequest, clientRoot: { ...clientRoot, sig: nonCanonical(clientRoot.sig) } }, "NO_SESSION"),
    // the empty string is the canonical base64url of no bytes, so it has a hash and the request opens a session
    sessionRequestCase("an empty client root sig", { ...wireRequest, clientRoot: { ...clientRoot, sig: "" } }, "OK"),
    // its length is not looked at: the session opens, unsafe (sessionStatus has the case)
    sessionRequestCase("a client root signature of 63 bytes", { ...wireRequest, clientRoot: { ...clientRoot, sig: encode(decode(clientRoot.sig).slice(0, 63)) } }, "OK"),
  ];


  // Recorded handshakes (sessions.md §Recorded handshakes): the session a recorded request and reply
  // opened, judged offline at each `at`, at all (at the earliest of its limits), the policyNotAfter a response in it
  // is checked with, null when the server's signatures do not verify. The reply's session id is bound to the request
  // it answers.
  const replyTo = (req: SessionRequest, signer: KeyName, o: Record<string, unknown> = {}, drop: string[] = []): SessionReply => {
    const root = (Object.hasOwn(o, "serverRoot") ? o.serverRoot : serverRoot) as { sig: string } | null;
    const body: Record<string, unknown> = {
      serverRoot: root, serverPolicyKey: keys["server-policy"].pub, serverKeyring: serverRing.services, serverKeyringSig: serverRing.sig,
      serverKeyringNotAfter: LIVE_NOT_AFTER, serverReplyCert: entryCert, nonce: SERVER_NONCE,
      sess: deriveSessionId(req.clientRoot?.sig ?? null, root?.sig ?? null, req.nonce, SERVER_NONCE, req), status: "attested", disabled: [],
      extensions: [], ...o,
    };
    for (const f of drop) delete body[f];
    return signAnyReply(body, keys[signer].priv);
  };
  const handshakeCase = (name: string, request: SessionRequest, reply: SessionReply, at: number[], o: { pin?: AnyKeyName; serverEntry?: string } = {}) => {
    const pin = o.pin ?? "server-policy";
    const serverEntry = o.serverEntry ?? "mcp-entry";
    const requestToken = tokenOf(request);
    const replyToken = tokenOf(reply);
    const s = recordedSession({ request: requestToken, reply: replyToken, pin: keyTextOfName(pin), serverEntry });
    const expected = { attested: s.attested, attestedAt: at.map((t) => s.attestedAt(t)), responseNotAfter: s.responseNotAfter ?? null };
    return { name, request, requestToken, reply, replyToken, pin, serverEntry, at, expected };
  };
  const clientRootAt = (t: number): SessionRequest => ({ ...request, clientRoot: clientRootUntil(t) });
  // Client material a reader refuses as malformed, recorded all the same: the session it opened is never attested.
  const unsignedRequest = withoutSig as unknown as SessionRequest;
  const unwindowedRingRequest = withoutRingWindow as unknown as SessionRequest;
  const unwindowedRootRequest = { ...wireRequest, clientRoot: unwindowedClientRoot } as unknown as SessionRequest;
  const serverRootByAnotherKey = signRoot(decode(policies.server.root), policies.server.rootId, keys["mcp-entry"].priv, LIVE_NOT_AFTER);
  const malformedKeyRequest = requestWithKey(otherKeys.bare) as unknown as SessionRequest;
  const unusableKeyRequest = requestWithKey(otherKeys["pi-mldsa44"]) as unknown as SessionRequest;
  const recordedHandshake = [
    handshakeCase("entry-key form, limited by the certificate", request, replyTo(request, "mcp-entry"), [CERT_NOT_AFTER, CERT_NOT_AFTER + 1]),
    handshakeCase("policy-key form, limited by the roots and keyrings", request, replyTo(request, "server-policy", {}, POLICY_KEY_FORM), [LIVE_NOT_AFTER, LIVE_NOT_AFTER + 1]),
    handshakeCase("client root's notAfter", clientRootAt(NOW), replyTo(clientRootAt(NOW), "mcp-entry"), [NOW, NOW + 1]),
    handshakeCase("client keyring's notAfter", withClientRing(newRing(NOW)), replyTo(withClientRing(newRing(NOW)), "mcp-entry"), [NOW, NOW + 1]),
    handshakeCase("server root's notAfter", request, replyTo(request, "mcp-entry", { serverRoot: serverRootUntil(NOW) }), [NOW, NOW + 1]),
    handshakeCase(
      "server keyring's notAfter",
      request,
      replyTo(request, "mcp-entry", { serverKeyringSig: serverRingUntil(NOW).sig, serverKeyringNotAfter: NOW }),
      [NOW, NOW + 1],
    ),
    handshakeCase(
      "attested at all at the earliest limit",
      clientRootAt(NOW + 3),
      replyTo(clientRootAt(NOW + 3), "mcp-entry", { serverKeyringSig: serverRingUntil(NOW + 2).sig, serverKeyringNotAfter: NOW + 2 }),
      [NOW + 2, NOW + 3],
    ),
    handshakeCase("unsafe", request, replyTo(request, "mcp-entry", { status: "unsafe", disabled: [TOOL] }), [NOW]),
    handshakeCase("a signed reply the client's shape check refuses", request, replyTo(request, "mcp-entry", {}, ["disabled"]), [NOW]),
    handshakeCase("another pin", request, replyTo(request, "mcp-entry"), [NOW], { pin: "client-policy" }),
    // the genuine handshake, recorded with a pin that holds the server policy key's bytes under another suite's name
    handshakeCase("a pin holding the reply's policy key bytes under another suite", request, replyTo(request, "mcp-entry"), [NOW], { pin: "server-policy-mldsa44" }),
    handshakeCase("the configured entry, not the reply's", request, replyTo(request, "github-tools", { serverReplyCert: certFor("github-tools", "github-tools") }), [NOW], { serverEntry: "mcp-entry" }),
    handshakeCase("configured for another entry", request, replyTo(request, "mcp-entry"), [NOW], { serverEntry: "github-tools" }),
    handshakeCase("a reply with no server root: no response limit", request, replyTo(request, "mcp-entry", { serverRoot: null }), [NOW]),
    handshakeCase("a server root another key signed: no response limit", request, replyTo(request, "mcp-entry", { serverRoot: serverRootByAnotherKey }), [NOW]),
    handshakeCase("client keyring window moved", { ...withClientRing(newRing(NOW)), clientKeyringNotAfter: LIVE_NOT_AFTER }, replyTo({ ...withClientRing(newRing(NOW)), clientKeyringNotAfter: LIVE_NOT_AFTER }, "mcp-entry"), [NOW]),
    handshakeCase("client root signed by another key", { ...request, clientRoot: newRoot(LIVE_NOT_AFTER, "server-policy") }, replyTo({ ...request, clientRoot: newRoot(LIVE_NOT_AFTER, "server-policy") }, "mcp-entry"), [NOW]),
    handshakeCase("request without a client keyring signature", unsignedRequest, replyTo(unsignedRequest, "mcp-entry"), [NOW]),
    handshakeCase("request without a client keyring notAfter", unwindowedRingRequest, replyTo(unwindowedRingRequest, "mcp-entry"), [NOW]),
    handshakeCase("client root without notAfter", unwindowedRootRequest, replyTo(unwindowedRootRequest, "mcp-entry"), [NOW]),
    // A recorded reply is read as a reply, extensions included; step 5 reads the client's live configuration, which a
    // record does not hold, so a reply listing an extension is judged with no requirement.
    handshakeCase("a reply without extensions", request, replyTo(request, "mcp-entry", {}, ["extensions"]), [NOW]),
    handshakeCase("a reply listing an extension, judged with no requirement", request, replyTo(request, "mcp-entry", { extensions: ["influence"] }), [NOW]),
    // A request holding a malformed key does not read, so the session it opened is never attested; one holding a key
    // in a suite the verifier does not implement reads, and that key verifies nothing.
    handshakeCase("a request holding a malformed key", malformedKeyRequest, replyTo(malformedKeyRequest, "mcp-entry"), [NOW]),
    handshakeCase("a request holding a key in a suite no implementation builds", unusableKeyRequest, replyTo(unusableKeyRequest, "mcp-entry"), [NOW]),
  ];
  check("recorded handshake answers", recordedHandshake.map((c) => [c.name, c.expected.attested, c.expected.attestedAt]), [
    ["entry-key form, limited by the certificate", true, [true, false]],
    ["policy-key form, limited by the roots and keyrings", true, [true, false]],
    ["client root's notAfter", true, [true, false]],
    ["client keyring's notAfter", true, [true, false]],
    ["server root's notAfter", true, [true, false]],
    ["server keyring's notAfter", true, [true, false]],
    ["attested at all at the earliest limit", true, [true, false]],
    ["unsafe", false, [false]],
    ["a signed reply the client's shape check refuses", false, [false]],
    ["another pin", false, [false]],
    ["a pin holding the reply's policy key bytes under another suite", false, [false]],
    ["the configured entry, not the reply's", false, [false]],
    ["configured for another entry", false, [false]],
    ["a reply with no server root: no response limit", false, [false]],
    ["a server root another key signed: no response limit", false, [false]],
    ["client keyring window moved", false, [false]],
    ["client root signed by another key", false, [false]],
    ["request without a client keyring signature", false, [false]],
    ["request without a client keyring notAfter", false, [false]],
    ["client root without notAfter", false, [false]],
    ["a reply without extensions", false, [false]],
    ["a reply listing an extension, judged with no requirement", true, [true]],
    ["a request holding a malformed key", false, [false]],
    ["a request holding a key in a suite no implementation builds", true, [true]],
  ]);
  // The server signed it, so only the shape check refuses it: live it is MALFORMED_REPLY, and offline never attested.
  const shapeRefused = recordedHandshake.find((c) => c.name === "a signed reply the client's shape check refuses")!;
  const serverPin = keys["server-policy"].pub;
  const shapeRefusedLive = checkSessionReply(shapeRefused.replyToken, request, serverPin, "mcp-entry", NOW);
  check("the shape-refused reply live", shapeRefusedLive, "MALFORMED_REPLY");
  // A response limit exists only where the server's signatures verify against the pin and the configured entry,
  // whatever the client's side, the status or the time: a reply that does not read, has no server root, or fails the
  // pin or the entry gives none.
  check("recorded handshake response limits", recordedHandshake.map((c) => [c.name, c.expected.responseNotAfter]), [
    ["entry-key form, limited by the certificate", LIVE_NOT_AFTER],
    ["policy-key form, limited by the roots and keyrings", LIVE_NOT_AFTER],
    ["client root's notAfter", LIVE_NOT_AFTER],
    ["client keyring's notAfter", LIVE_NOT_AFTER],
    ["server root's notAfter", NOW],
    ["server keyring's notAfter", NOW],
    ["attested at all at the earliest limit", NOW + 2],
    ["unsafe", LIVE_NOT_AFTER],
    ["a signed reply the client's shape check refuses", null],
    ["another pin", null],
    ["a pin holding the reply's policy key bytes under another suite", null],
    ["the configured entry, not the reply's", null],
    ["configured for another entry", null],
    ["a reply with no server root: no response limit", null],
    ["a server root another key signed: no response limit", null],
    ["client keyring window moved", LIVE_NOT_AFTER],
    ["client root signed by another key", LIVE_NOT_AFTER],
    ["request without a client keyring signature", LIVE_NOT_AFTER],
    ["request without a client keyring notAfter", LIVE_NOT_AFTER],
    ["client root without notAfter", LIVE_NOT_AFTER],
    ["a reply without extensions", null],
    ["a reply listing an extension, judged with no requirement", LIVE_NOT_AFTER],
    ["a request holding a malformed key", LIVE_NOT_AFTER],
    ["a request holding a key in a suite no implementation builds", LIVE_NOT_AFTER],
  ]);

  // Recorded calls (verification.md §Offline verification): each call is checked by the offline verifier in the
  // session of the handshake it names, against the client keyring and root of that handshake's request and its reply's
  // session id, then limited to the session (OUTSIDE_SESSION). The calls are one record set, in order: one set of spent
  // nonce keys for them all, whatever handshakes the set holds.
  type RecordedCallInput = Omit<
    CaseInputs, "name" | "keyring" | "sess" | "allowedOrigins" | "actsOn" | "allowedExtensions" | "blocksToken"
  > & {
    handshake: number;
    chainToken: string;
    blocksToken: string | null;
    rid: string;
    recordedTs: { last: number };
    prompt: string;
  };
  /**
   * A call recorded at `ts` in the session `reply` opened, its stamps committing to `o.blocks` (the base call's), its
   * hop by `o.by` (pi unless given), signed with pi's key whoever it names.
   */
  const callIn = (
    reply: SessionReply, ts: number, callId: string,
    o: { forged?: boolean; blocks?: [BlockJson, BlockJson]; by?: string } = {},
  ): RecordedCallInput => {
    const bind = bindMcpCall(TOOL, callId, ARGS);
    const sess = reply.sess;
    const blocks = o.blocks ?? [ORIGIN_BLOCK, HOP_BLOCK];
    const by = o.by ?? "pi";
    const first = stampBy({ ...originFields, ts: ts - 1000, sess, rcv: by, ext: extOf(blocks[0]) }, "session");
    const hopSigner = o.forged === true ? "session" : "pi";
    const hop = { ...hopFields(first.sig), svc: by, ts, sess, bind, ext: extOf(blocks[1]) };
    const chain = [first, stampBy(hop, hopSigner)];
    return {
      handshake: 0, chain, chainToken: tokenOf(chain), expectedBind: bind, blocks,
      blocksToken: tokenOf(blocks), policy: "client", proofRoute: CALL_ROUTE, receiver: CALL_RCV,
      receiverInRoute: true, nonceKey: nonceKey([RID, callId, "req"]), rid: RID, recordedTs: { last: ts }, prompt: PROMPT,
    };
  };
  /** A record set checked by a verifier that acts on example and carries any name. */
  const RECORD_SETTINGS = { actsOn: EXAMPLE, allowedExtensions: null };
  /**
   * A record set: each call by the offline verifier with `settings`, then, when it acts on influence, the extension's
   * reading of the items once the offline order gives OK, and only then the session's limits (verification.md, Offline
   * verification, row 9).
   */
  const recordedCallCase = (
    name: string, handshakes: { request: SessionRequest; reply: SessionReply }[], calls: RecordedCallInput[],
    settings: { actsOn: string[]; allowedExtensions: string[] | null } = RECORD_SETTINGS,
  ) => {
    const recorded = handshakes.map((h) => ({
      request: h.request, requestToken: tokenOf(h.request), reply: h.reply, replyToken: tokenOf(h.reply),
      pin: "server-policy" as KeyName, serverEntry: "mcp-entry",
    }));
    const sessions = recorded.map((h) =>
      recordedSession({
        request: h.requestToken, reply: h.replyToken, pin: keys[h.pin].pub, serverEntry: h.serverEntry,
      }),
    );
    const records = newRecordSet();
    const expected = calls.map((c) => {
      const session = sessions[c.handshake]!;
      const cfg = session.callConfig({
        allowedOrigins: ["session"], seen: records.spent, callMaxAgeMs: CALL_MAX_AGE_MS, runMaxAgeMs: RUN_MAX_AGE_MS,
        extensions: settingsOf(settings),
      });
      if (cfg === undefined) throw new Error(`recorded call ${name}: its session is not attested`);
      const v = verifyChainOffline(
        {
          chain: c.chainToken, expectedBind: c.expectedBind, blocks: c.blocksToken, proof: proofTokenOf(c),
          receiver: c.receiver, receiverInRoute: c.receiverInRoute, rid: c.rid, recordedTs: c.recordedTs,
          prompt: c.prompt,
        },
        { ...cfg, nonceKey: c.nonceKey },
      );
      const reason = settings.actsOn.includes(INFLUENCE)
        ? recordedCallReason(v, session, c.recordedTs.last)
        : callInSession(session, v.reason, c.recordedTs.last);
      if (reason === undefined) throw new Error(`recorded call ${name}: its session is not attested`);
      return { reason };
    });
    return {
      name, handshakes: recorded, allowedOrigins: ["session"], ...settings, callMaxAgeMs: CALL_MAX_AGE_MS,
      runMaxAgeMs: RUN_MAX_AGE_MS, calls, expected,
    };
  };
  const entryKeyReply = replyTo(request, "mcp-entry");
  const shortRoot = clientRootAt(NOW);
  const shortRootReply = replyTo(shortRoot, "mcp-entry");
  const inSession = { request, reply: entryKeyReply };
  // The client policy key signs the keyring's text, so a key the verifier cannot use can stand in a signed request:
  // the session is attested, the key is kept in its calls' config and verifies nothing, and only a stamp under it
  // fails. A request holding a malformed key does not read, and a call in its session has no result: recordedHandshake
  // has that case.
  const unusableKey = unusableKeyRequest;
  const unusableKeyReply = replyTo(unusableKey, "mcp-entry");
  const recordedCall = [
    recordedCallCase("at the certificate's notAfter", [inSession], [callIn(entryKeyReply, CERT_NOT_AFTER, "call-1")]),
    recordedCallCase("past the certificate's notAfter", [inSession], [callIn(entryKeyReply, CERT_NOT_AFTER + 1, "call-1")]),
    recordedCallCase("past the client root's notAfter", [{ request: shortRoot, reply: shortRootReply }], [callIn(shortRootReply, NOW, "call-1"), callIn(shortRootReply, NOW + 1, "call-2")]),
    recordedCallCase("a failing call keeps its result past the limit", [{ request: shortRoot, reply: shortRootReply }], [callIn(shortRootReply, NOW + 1, "call-1", { forged: true })]),
    recordedCallCase("replay in the record set", [inSession], [callIn(entryKeyReply, NOW, "call-1"), callIn(entryKeyReply, NOW + 60_000, "call-1")]),
    recordedCallCase("a repeated handshake resets no spent key", [inSession, inSession], [callIn(entryKeyReply, NOW, "call-1"), { ...callIn(entryKeyReply, NOW, "call-1"), handshake: 1 }]),
    recordedCallCase("a client key the verifier cannot use signs no call", [{ request: unusableKey, reply: unusableKeyReply }], [callIn(unusableKeyReply, NOW, "call-1"), callIn(unusableKeyReply, NOW, "call-2", { by: "orders" })]),
    // Check 8b on a recorded call: the first is recorded with another route's proof, not the one its stamp commits
    // to, and spends no key, so the same call recorded with its own proof verifies after it.
    recordedCallCase("recorded with another route's proof, then with its own", [inSession], [{ ...callIn(entryKeyReply, NOW, "call-1"), proofRoute: OTHER_ROUTE }, callIn(entryKeyReply, NOW, "call-1")]),
  ];
  check("recorded call answers", recordedCall.map((c) => [c.name, c.expected]), [
    ["at the certificate's notAfter", [{ reason: "OK" }]],
    ["past the certificate's notAfter", [{ reason: "OUTSIDE_SESSION" }]],
    ["past the client root's notAfter", [{ reason: "OK" }, { reason: "OUTSIDE_SESSION" }]],
    ["a failing call keeps its result past the limit", [{ reason: "BAD_SIGNATURE" }]],
    ["replay in the record set", [{ reason: "OK" }, { reason: "REPLAY" }]],
    ["a repeated handshake resets no spent key", [{ reason: "OK" }, { reason: "REPLAY" }]],
    ["a client key the verifier cannot use signs no call", [{ reason: "OK" }, { reason: "BAD_SIGNATURE" }]],
    ["recorded with another route's proof, then with its own", [{ reason: "PROOF_MISMATCH" }, { reason: "OK" }]],
  ]);

  // The influence the client's run holds: the origin names influence with nothing to add, and the client's hop
  // carries the session's whole influence (influence.md, Over MCP).
  const SESSION_ENTRIES: JsonValue[] = [
    { cls: "third-party", src: "web:example.com", h: "h2" },
    { cls: "private", src: "github:acme/app#42", h: "h1", cid: "cid-1", owner: "alice" },
  ];
  const THIRD_PARTY = SESSION_ENTRIES[0]!;
  const INFLUENCE_ORIGIN: BlockJson = { items: { influence: [] }, requires: [] };
  const influenceHop = (items: JsonValue[]): BlockJson => ({ items: { influence: items }, requires: [] });
  /** A response's label, which a request's block must not take for an entry: it has no `src` and no `h`. */
  const A_LABEL: JsonValue = { cls: "private", cid: "cid-1", owner: "alice" };
  /** The session's private entry with an empty owner, which is refused, never read as no owner. */
  const EMPTY_OWNER: JsonValue = { ...(SESSION_ENTRIES[1] as object), owner: "" };

  // Recorded local steps (MCP profile): the client's own steps, checked against its keyring and root, its blocks and
  // its signed local rules: the chain, then the items under influence (INFLUENCE_MISMATCH), then POLICY_EXPIRED,
  // PROOF_MISMATCH for a recorded route verdict its chain does not bear out, RULES_MISMATCH and VERDICT_MISMATCH. The
  // chain check holds the step's stamp to the proof recorded for it (check 8b, PROOF_MISMATCH). The gate's verdict is
  // re-derived under the classes of the entries in the step's blocks.
  const LOCAL_RULES: LocalRules = parseLocalRules({ v: 1, folders: [{ path: ".", access: ["read"] }], programs: [] });
  const OTHER_RULES: LocalRules = parseLocalRules({ v: 1, folders: [{ path: ".", access: ["read"] }, { path: "out", access: ["write"], destination: "public" }], programs: [] });
  const READ_NOTES: Resolved = { paths: [{ need: "read", at: "notes.md" }], programs: [], parse: "ok", readOnly: true };
  const READ_OUTSIDE: Resolved = { paths: [{ need: "read", at: "outside" }], programs: [], parse: "ok", readOnly: true };
  const NOTHING: Resolved = { paths: [], programs: [], parse: "ok", readOnly: false };
  // a copy of a file into the public folder `out`, which OTHER_RULES lets the gate write unless the session holds
  // both untrusted content and private data
  const COPY_OUT: Resolved = {
    paths: [{ need: "read", at: "notes.md" }, { need: "write", at: "out/notes.md" }],
    programs: [], parse: "ok", readOnly: false,
  };
  const LOCAL_SIGNERS = { svcs: ["session", "pi"], inst: "pi-1" };
  const STEP_TS = NOW - 1000;
  const stepOrigin = stampBy({ ...originFields, sess: "", ext: extOf(INFLUENCE_ORIGIN) }, "session");
  type LocalDecision = { tool: string; callId: string; input: Record<string, unknown>; resolved: Resolved; verdict: LocalVerdict; routeAllowed: boolean; rulesHash: string | null };
  type LocalClient = { keyring: Record<string, KeyName>; policy: "client"; rootNotAfter: number; keyringNotAfter: number; rules: LocalRules | null };
  /**
   * A local step; `o.signed` is the blocks its stamps commit to (the origin's, then the hop's with the session's
   * entries), and `o.carried` the blocks the record carries, the signed ones unless set. `o.proofRoute` is the route
   * whose proof the record carries, the step's own when it is listed and none when it is not, unless set; the step's
   * stamp commits to that proof unless `o.commits` names the route it signed for instead, null for none.
   */
  const localStepCase = (
    name: string,
    d: Partial<LocalDecision> = {},
    o: {
      client?: Partial<LocalClient>; proofRoute?: string | null; commits?: string | null; seen?: string[]; age?: number;
      signed?: [BlockJson, BlockJson]; carried?: BlockJson[]; keySpent?: boolean;
    } = {},
  ) => {
    const decision: LocalDecision = { tool: "read", callId: "tc-1", input: { path: "notes.md" }, resolved: READ_NOTES, verdict: "OK", routeAllowed: true, rulesHash: rulesHash(LOCAL_RULES), ...d };
    const client: LocalClient = { keyring: { session: "session", pi: "pi" }, policy: "client", rootNotAfter: LIVE_NOT_AFTER, keyringNotAfter: LIVE_NOT_AFTER, rules: LOCAL_RULES, ...o.client };
    const signed = o.signed ?? [INFLUENCE_ORIGIN, influenceHop(SESSION_ENTRIES)];
    const first = signed[0] === INFLUENCE_ORIGIN
      ? stepOrigin
      : stampBy({ ...originFields, sess: "", ext: extOf(signed[0]) }, "session");
    // the step's time: `age` ms after the run's origin, or the usual step time
    const stepTs = o.age === undefined ? STEP_TS : first.ts + o.age;
    const proofRoute = Object.hasOwn(o, "proofRoute") ? o.proofRoute! : decision.routeAllowed ? routeOf(["session", "pi", localReceiver(decision.tool)]) : null;
    const commits = Object.hasOwn(o, "commits") ? o.commits! : proofRoute;
    const committed = commits === null ? null : policies.client.proofs[commits]!;
    const stepFields = {
      svc: "pi", inst: "pi-1", rid: RID, ts: stepTs, prev: after(first.sig), toolName: decision.tool, callId: decision.callId, input: decision.input,
      resolved: decision.resolved, verdict: decision.verdict, listed: decision.routeAllowed, rulesHash: decision.rulesHash,
      block: blockOf(signed[1] as unknown as JsonValue), proof: committed,
    };
    // The step's stamp by hand: no session, the receiver local:<tool>, bound to the call and the decision.
    const stepStamp = stampBy({
      svc: "pi", inst: "pi-1", rid: RID, ts: stepTs, sess: "", rcv: localReceiver(decision.tool), bind: localStepBind(stepFields),
      ext: extOf(signed[1]), proof: commitOf(committed), prev: after(first.sig),
    }, "pi");
    // The gate's own writer signs the same stamp where the step has a proof exactly when its route is listed, and
    // refuses to sign any other: those the cases craft.
    const written = readOr(() => stampLocalStep(stepFields, keys.pi.priv));
    check(`local step ${name}, by the SDK's writer`, written, decision.routeAllowed === (committed !== null) ? stepStamp : undefined);
    const chain = [first, stepStamp];
    // what bindLocalTool hashes, and what the step records as one token
    const decided = {
      callId: decision.callId, resolved: decision.resolved, verdict: decision.verdict,
      routeAllowed: decision.routeAllowed, rulesHash: decision.rulesHash,
    };
    const blocks = o.carried ?? signed;
    const step = {
      ...decision, decisionToken: tokenOf(decided), rid: RID, now: stepTs, chain, chainToken: tokenOf(chain),
      proofRoute, blocks, blocksToken: tokenOf(blocks),
    };
    const run = { prompt: PROMPT, ts: [first.ts] };
    const seen = o.seen ?? [];
    const spent = new Set(seen);
    const result = verifyRecordedLocalStep(
      {
        tool: decision.tool, callId: decision.callId, input: decision.input, decision: step.decisionToken,
        rid: step.rid, now: step.now, chain: step.chainToken,
        proof: proofTokenOf({ policy: "client", proofRoute }), blocks: step.blocksToken,
      },
      {
        client: {
          keyring: resolveKeyring(client.keyring), root: rootOf(client.policy), rootId: policies[client.policy].rootId,
          rootNotAfter: client.rootNotAfter, keyringNotAfter: client.keyringNotAfter, rules: client.rules,
        },
        signers: LOCAL_SIGNERS,
        run: { prompt: run.prompt, ts: new Set(run.ts) },
        seen: spent,
      },
    );
    const stepKey = nonceKey([RID, decision.callId, "local"]);
    if (o.keySpent !== undefined) check(`local step ${name} spends its key`, spent.has(stepKey), o.keySpent);
    return {
      name, client, signers: LOCAL_SIGNERS, step, run, seen, ...(o.keySpent === undefined ? {} : { keySpent: o.keySpent }),
      expected: { reason: result.reason, verdict: result.verdict ?? null },
    };
  };
  const NOT_AN_ENTRY_HOP = influenceHop([THIRD_PARTY, A_LABEL]);
  // a listed step commits to its route's proof, and an unlisted one to none, its stamp's `proof` holding ""
  const UNLISTED = {
    tool: "bash", input: { command: "ls" }, resolved: NOTHING, verdict: "PATH_NOT_ALLOWED", routeAllowed: false,
  } as const;
  const COPY = {
    input: { path: "notes.md", to: "out/notes.md" }, resolved: COPY_OUT, rulesHash: rulesHash(OTHER_RULES),
  };
  const recordedLocalStep = [
    localStepCase("allowed"),
    localStepCase("refused by the rules", { input: { path: "/etc/passwd" }, resolved: READ_OUTSIDE, verdict: "SCOPE_DENIED" }),
    localStepCase("unlisted tool", UNLISTED, { keySpent: true }),
    localStepCase("no rules", { resolved: NOTHING, verdict: "SCOPE_DENIED", rulesHash: null }, { client: { rules: null } }),
    localStepCase("at the client root's notAfter", {}, { client: { rootNotAfter: STEP_TS } }),
    localStepCase("client root expired", {}, { client: { rootNotAfter: STEP_TS - 1 } }),
    localStepCase("client keyring expired", {}, { client: { keyringNotAfter: STEP_TS - 1 } }),
    localStepCase("client root expired, bad signature first", {}, { client: { rootNotAfter: STEP_TS - 1, keyring: { session: "session", pi: "gateway" } } }),
    // The route verdict the step recorded against what its chain proves: the stamp commits to the proof recorded, so
    // check 8b holds, and only the verdict disagrees.
    localStepCase("listed but not proven", {}, { proofRoute: CALL_ROUTE, keySpent: true }),
    // the route verdict comes before the rules hash: this step fails both
    localStepCase("listed but not proven, its rules hash not the client's", { rulesHash: rulesHash(OTHER_RULES) }, { proofRoute: CALL_ROUTE, keySpent: true }),
    localStepCase("proven but recorded as not listed", { resolved: NOTHING, verdict: "PATH_NOT_ALLOWED", routeAllowed: false }, { proofRoute: LOCAL_ROUTE, keySpent: true }),
    // Check 8b on a step: its stamp is held to the proof recorded for it, "" where none is, before its key is spent.
    localStepCase("listed, its proof dropped from the record", {}, { proofRoute: null, commits: LOCAL_ROUTE, keySpent: false }),
    localStepCase("listed, recorded with another route's proof", {}, { proofRoute: CALL_ROUTE, commits: LOCAL_ROUTE, keySpent: false }),
    localStepCase("listed, its stamp's proof empty beside its proof", {}, { proofRoute: LOCAL_ROUTE, commits: null, keySpent: false }),
    localStepCase("unlisted tool, recorded with a proof", UNLISTED, { proofRoute: LOCAL_ROUTE, commits: null, keySpent: false }),
    localStepCase("expired before the proof", { resolved: NOTHING, verdict: "PATH_NOT_ALLOWED", routeAllowed: false }, { proofRoute: LOCAL_ROUTE, client: { rootNotAfter: STEP_TS - 1 } }),
    localStepCase("rules hash not the client's", { rulesHash: rulesHash(OTHER_RULES) }),
    localStepCase("verdict not the rules'", { input: { path: "/etc/passwd" }, resolved: READ_OUTSIDE, verdict: "OK" }),
    localStepCase("verdict not the rules', unlisted tool resolving something", { tool: "bash", input: { command: "cat notes.md" }, resolved: READ_NOTES, verdict: "PATH_NOT_ALLOWED", routeAllowed: false }),
    localStepCase("rules mismatch before verdict mismatch", { rulesHash: null, verdict: "SCOPE_DENIED" }),
    localStepCase("replay in the record set", {}, { seen: [nonceKey([RID, "tc-1", "local"])] }),
    localStepCase("at the run window", {}, { age: RUN_MAX_AGE_MS }),
    localStepCase("1 ms past the run window", {}, { age: RUN_MAX_AGE_MS + 1 }),
    // The step's blocks: matched to its stamps first (check 9a), then its items read as entries, after the chain check
    // (which goes on for an unproven route) and before the step's POLICY_EXPIRED check.
    localStepCase("a block altered", {}, { carried: [INFLUENCE_ORIGIN, influenceHop([THIRD_PARTY, { ...(SESSION_ENTRIES[1] as object), owner: "bob" }])] }),
    localStepCase("an influence item that is not an entry", {}, { signed: [INFLUENCE_ORIGIN, NOT_AN_ENTRY_HOP] }),
    localStepCase("an influence item that is not an entry, in the origin's block", {}, { signed: [influenceHop([A_LABEL]), influenceHop(SESSION_ENTRIES)] }),
    localStepCase("an influence item that is not an entry, under an expired root", {}, { signed: [INFLUENCE_ORIGIN, NOT_AN_ENTRY_HOP], client: { rootNotAfter: STEP_TS - 1 } }),
    localStepCase("an influence item that is not an entry, in an unlisted step", UNLISTED, { signed: [INFLUENCE_ORIGIN, NOT_AN_ENTRY_HOP] }),
    localStepCase("an influence item that is not an entry, and a bad signature", {}, { signed: [INFLUENCE_ORIGIN, NOT_AN_ENTRY_HOP], client: { keyring: { session: "session", pi: "gateway" } } }),
    // The gate's verdict under the classes of the step's entries: a write into a public folder is refused while the
    // session holds untrusted content and private data, and allowed with no entries. The client's policy lists one
    // local tool, read; the verdict is re-derived from the resolution the step recorded, whatever the tool is called.
    localStepCase("a write into a public folder, under untrusted and private entries", { ...COPY, verdict: "INFLUENCE_DENIED" }, { client: { rules: OTHER_RULES } }),
    localStepCase("a write into a public folder, signed as allowed under untrusted and private entries", { ...COPY, verdict: "OK" }, { client: { rules: OTHER_RULES } }),
    localStepCase("a write into a public folder, with no entries", { ...COPY, verdict: "OK" }, { client: { rules: OTHER_RULES }, signed: [INFLUENCE_ORIGIN, influenceHop([])] }),
    // The local gate applies the owner-aware rule alone (influence.md, Over MCP): every stamp of the step is the
    // client's own, so a hop block that does not name influence refuses nothing, and a private entry with nothing
    // untrusted lets the write through.
    ...(() => {
      const signed: [BlockJson, BlockJson] = [influenceHop([SESSION_ENTRIES[1]!]), EMPTY];
      return [
        localStepCase(`${PRIVATE_ORIGIN_EMPTY_HOP}, signed as allowed`, { ...COPY, verdict: "OK" }, { client: { rules: OTHER_RULES }, signed }),
        localStepCase(`${PRIVATE_ORIGIN_EMPTY_HOP}, signed as refused`, { ...COPY, verdict: "INFLUENCE_DENIED" }, { client: { rules: OTHER_RULES }, signed }),
      ];
    })(),
  ];
  check("recorded local step answers", recordedLocalStep.map((c) => [c.name, c.expected.reason, c.expected.verdict]), [
    ["allowed", "OK", "OK"],
    ["refused by the rules", "OK", "SCOPE_DENIED"],
    ["unlisted tool", "OK", "PATH_NOT_ALLOWED"],
    ["no rules", "OK", "SCOPE_DENIED"],
    ["at the client root's notAfter", "OK", "OK"],
    ["client root expired", "POLICY_EXPIRED", null],
    ["client keyring expired", "POLICY_EXPIRED", null],
    ["client root expired, bad signature first", "BAD_SIGNATURE", null],
    ["listed but not proven", "PROOF_MISMATCH", null],
    ["listed but not proven, its rules hash not the client's", "PROOF_MISMATCH", null],
    ["proven but recorded as not listed", "PROOF_MISMATCH", null],
    ["listed, its proof dropped from the record", "PROOF_MISMATCH", null],
    ["listed, recorded with another route's proof", "PROOF_MISMATCH", null],
    ["listed, its stamp's proof empty beside its proof", "PROOF_MISMATCH", null],
    ["unlisted tool, recorded with a proof", "PROOF_MISMATCH", null],
    ["expired before the proof", "POLICY_EXPIRED", null],
    ["rules hash not the client's", "RULES_MISMATCH", null],
    ["verdict not the rules'", "VERDICT_MISMATCH", null],
    ["verdict not the rules', unlisted tool resolving something", "VERDICT_MISMATCH", null],
    ["rules mismatch before verdict mismatch", "RULES_MISMATCH", null],
    ["replay in the record set", "REPLAY", null],
    ["at the run window", "OK", "OK"],
    ["1 ms past the run window", "EXPIRED", null],
    ["a block altered", "EXTENSION_MISMATCH", null],
    ["an influence item that is not an entry", "INFLUENCE_MISMATCH", null],
    ["an influence item that is not an entry, in the origin's block", "INFLUENCE_MISMATCH", null],
    ["an influence item that is not an entry, under an expired root", "INFLUENCE_MISMATCH", null],
    ["an influence item that is not an entry, in an unlisted step", "INFLUENCE_MISMATCH", null],
    ["an influence item that is not an entry, and a bad signature", "BAD_SIGNATURE", null],
    ["a write into a public folder, under untrusted and private entries", "OK", "INFLUENCE_DENIED"],
    ["a write into a public folder, signed as allowed under untrusted and private entries", "VERDICT_MISMATCH", null],
    ["a write into a public folder, with no entries", "OK", "OK"],
    [`${PRIVATE_ORIGIN_EMPTY_HOP}, signed as allowed`, "OK", "OK"],
    [`${PRIVATE_ORIGIN_EMPTY_HOP}, signed as refused`, "VERDICT_MISMATCH", null],
  ]);

  // The server's response through the client's check (MCP profile): the attestation carries one block per stamp of the
  // response chain, and the client checks it with its own actsOn and allowedExtensions, check 9c included.
  const RESULT_BODY = { content: [{ type: "text", text: "opened #43" }], isError: false };
  const RESULT_HASH = bindResult(RESULT_BODY);
  const RESPONSE_SERVER = {
    policy: "server" as const,
    keyring: { "mcp-entry": "mcp-entry", "github-tools": "github-tools" } as Record<string, KeyName>,
    allowedOrigins: ["mcp-entry"],
    sess: SESS,
    policyNotAfter: 4_102_444_800_000,
    nonceTtlMs: NONCE_TTL_MS,
  };
  const ENTRY_BLOCK: BlockJson = { items: { example: [] }, requires: [] };
  const TOOLS_BLOCK: BlockJson = { items: { example: [{ note: "r1" }] }, requires: [] };
  /** The server's response chain to the call `callId`, each stamp committing to its ext in `exts`. */
  const SERVER_PROOF = policies.server.proofs[SERVER_ROUTE]!;
  /**
   * The server's response chain to the call `callId`, each stamp committing to its ext in `exts` and holding its
   * `proof` in `proofs`: the entry's the commitment to the server's route proof, the response stamp's "", unless given.
   */
  const responseChain = (exts: [string, string], callId = CALL_ID, proofs: [string, string] = [commitOf(SERVER_PROOF), ""]): Stamp[] => {
    const first = stampBy({
      svc: "mcp-entry", inst: "entry-1", rid: RID, ts: NOW - 800, sess: SESS, rcv: "github-tools",
      bind: bindMcpCall(TOOL, callId, ARGS), ext: exts[0], proof: proofs[0], prev: "",
    }, "mcp-entry");
    const last = stampBy({
      svc: "github-tools", inst: "gh-1", rid: RID, ts: NOW - 500, sess: SESS, rcv: "pi",
      bind: bindResponse(RESULT_HASH, callId), ext: exts[1], proof: proofs[1], prev: after(first.sig),
    }, "github-tools");
    return [first, last];
  };
  /** An attestation carrying `blocks`, over a chain whose stamps commit to them unless `chain` is given. */
  const attestationOver = (
    blocks: BlockJson[], chain = responseChain([extOf(blocks[0]!), extOf(blocks[1]!)]),
  ): Record<string, unknown> =>
    ({ blocks, chain, proof: SERVER_PROOF, resultHash: RESULT_HASH });
  const attestationCase = (
    name: string, attestation: Record<string, unknown>, expected: string,
    o: { actsOn?: string[]; allowedExtensions?: string[]; callId?: string; rid?: string; keySpent?: boolean } = {},
  ) => {
    const result = RESULT_BODY;
    const attestationToken = name === UNSORTED_ATTESTATION_CASE
      ? unsortedAttestationToken(attestation as Attestation)
      : tokenOf(attestation);
    const call = { rid: o.rid ?? RID, callId: o.callId ?? CALL_ID, receiver: "pi" };
    const actsOn = o.actsOn ?? EXAMPLE;
    const allowedExtensions = o.allowedExtensions ?? null;
    const nonces = new NonceCache(RESPONSE_SERVER.nonceTtlMs);
    const got = verifyResponse(attestationToken, result, call, {
      keyrings: [{ keys: resolveKeyring(RESPONSE_SERVER.keyring), notAfter: RESPONSE_SERVER.policyNotAfter }],
      roots: [{ root: rootOf("server"), rootId: policies.server.rootId, notAfter: RESPONSE_SERVER.policyNotAfter }],
      allowedOrigins: RESPONSE_SERVER.allowedOrigins, sess: RESPONSE_SERVER.sess,
      nonces, now: NOW, policyNotAfter: RESPONSE_SERVER.policyNotAfter,
      extensions: settingsOf({ actsOn, allowedExtensions }),
    });
    check(`response attestation ${name}`, got.reason, expected);
    // a response's unproven route and its proof mismatch name no one: the client passes no peer
    if (expected !== "OK") check(`response attestation ${name} names no one`, [got.suspectSvc, got.suspectInst], ["", ""]);
    if (o.keySpent !== undefined) {
      check(`response attestation ${name} spends its key`, nonces.seenBefore(nonceKey([call.rid, call.callId, "resp"]), NOW), o.keySpent);
    }
    return {
      name, attestation, attestationToken, result, call, actsOn, allowedExtensions, server: RESPONSE_SERVER, now: NOW,
      ...(o.keySpent === undefined ? {} : { keySpent: o.keySpent }), expected: { reason: expected },
    };
  };
  const BASE_BLOCKS = [ENTRY_BLOCK, TOOLS_BLOCK];
  const attested = attestationOver(BASE_BLOCKS);
  // a chain whose every ext is "", which an absent blocks token would match: the attestation has no absent form
  const emptyResponse = responseChain(["", ""]);
  const { blocks: _blocks, ...noBlocks } = attested;
  const responseAttestation = [
    attestationCase("attested", attested, "OK", { keySpent: true }),
    // The proof commitment (check 8b): the route leaves the receiver off, so the entry's stamp, which hands to the
    // last signer, commits to the attestation's proof; the response stamp's own proof is not compared.
    ...(() => {
      const exts: [string, string] = [extOf(ENTRY_BLOCK), extOf(TOOLS_BLOCK)];
      const committed = commitOf(SERVER_PROOF);
      const holding = (proofs: [string, string]) => attestationOver(BASE_BLOCKS, responseChain(exts, CALL_ID, proofs));
      const callProof = policies.client.proofs[CALL_ROUTE]!;
      const oneSibling: MerkleProof = { ...SERVER_PROOF, siblings: [encode(sha256(utf8("another sibling"))), ...SERVER_PROOF.siblings.slice(1)] };
      const unreadable = { ...SERVER_PROOF, dirs: SERVER_PROOF.dirs.slice(1) };
      const shortSalt: MerkleProof = { ...SERVER_PROOF, leafSalt: encode(decode(SERVER_PROOF.leafSalt).slice(0, 15)) };
      // one stamp, by the entry, to the client: no stamp's rcv ends the route, so none signed for the proof
      const single = stampBy({
        svc: "mcp-entry", inst: "entry-1", rid: RID, ts: NOW - 800, sess: SESS, rcv: "pi",
        bind: bindResponse(RESULT_HASH, CALL_ID), ext: "", proof: committed, prev: "",
      }, "mcp-entry");
      return [
        attestationCase("the proof swapped for another route's", { ...attested, proof: callProof }, "PROOF_MISMATCH", { keySpent: false }),
        attestationCase("the proof altered by one sibling", { ...attested, proof: oneSibling }, "PROOF_MISMATCH", { keySpent: false }),
        attestationCase("the entry stamp's proof empty", holding(["", ""]), "PROOF_MISMATCH", { keySpent: false }),
        attestationCase("the response stamp committing, the entry stamp's proof empty", holding(["", committed]), "PROOF_MISMATCH", { keySpent: false }),
        attestationCase("the response stamp committing too", holding([committed, committed]), "OK"),
        attestationCase("a chain of one stamp", { blocks: [EMPTY], chain: [single], proof: SERVER_PROOF, resultHash: RESULT_HASH }, "PROOF_MISMATCH", { keySpent: false }),
        // a proof that fails step 1 of the proof checks is part of an attestation that does not read
        attestationCase("a proof that does not read", { ...attested, proof: unreadable }, "CHAIN_MISSING", { keySpent: false }),
        attestationCase("no proof", { blocks: attested.blocks, chain: attested.chain, resultHash: RESULT_HASH }, "CHAIN_MISSING"),
        attestationCase("a null proof", { ...attested, proof: null }, "CHAIN_MISSING"),
        // a proof that reads and proves nothing, as the entry committed to it: the route is unproven, and names no one
        attestationCase(
          "a proof with a salt of 15 bytes, which the entry stamp commits to",
          { ...holding([commitOf(shortSalt), ""]), proof: shortSalt }, "PATH_NOT_ALLOWED", { keySpent: true },
        ),
        attestationCase(
          "another route's proof, which the entry stamp commits to",
          { ...holding([commitOf(callProof), ""]), proof: callProof }, "PATH_NOT_ALLOWED", { keySpent: true },
        ),
      ];
    })(),
    attestationCase("a member the attestation does not have", { ...attested, extra: 1 }, "CHAIN_MISSING"),
    attestationCase("a labels member in place of blocks", { ...noBlocks, chain: emptyResponse, labels: [A_LABEL] }, "CHAIN_MISSING"),
    attestationCase("no blocks member, every ext empty", { ...noBlocks, chain: emptyResponse }, "CHAIN_MISSING"),
    attestationCase("blocks null, every ext empty", { ...attested, blocks: null, chain: emptyResponse }, "CHAIN_MISSING"),
    // signed over the second element's JCS, so only the attestation's reading of blocks refuses it
    ...(() => {
      const extra = { ...TOOLS_BLOCK, note: "n1" };
      const chain = responseChain([extOf(ENTRY_BLOCK), hashOf(extra)]);
      return [attestationCase("a blocks that is not an array of blocks", { ...attested, blocks: [ENTRY_BLOCK, extra], chain }, "CHAIN_MISSING")];
    })(),
    attestationCase(UNSORTED_ATTESTATION_CASE, attested, "CHAIN_MISSING"),
    // the missing block would be the empty block, which the last stamp commits to: still one block per stamp
    attestationCase(
      "one block for two stamps, the stamp without one committing to the empty block",
      attestationOver([ENTRY_BLOCK], responseChain([extOf(ENTRY_BLOCK), ""])), "EXTENSION_MISMATCH",
    ),
    attestationCase("a block altered", { ...attested, blocks: [ENTRY_BLOCK, { items: { example: [{ note: "r2" }] }, requires: [] }] }, "EXTENSION_MISMATCH"),
    attestationCase("a result hash for another result", { ...attested, resultHash: bindResult({ content: [], isError: false }) }, "BINDING_MISMATCH"),
    // the client's pre-check, before the result hash and the chain (verification.md, A response, on the client)
    attestationCase("a first stamp whose rid is not the call's", attested, "RID_MISMATCH", { rid: "rid-2" }),
    attestationCase("a name the client's allowed list does not hold", attested, "EXTENSION_NOT_ALLOWED", { actsOn: [], allowedExtensions: [INFLUENCE] }),
    // check 9c, on the responder's last block only: the client is held to what the responder requires of it
    attestationCase(
      "the last block requires example, which the client does not act on",
      attestationOver([ENTRY_BLOCK, { ...TOOLS_BLOCK, requires: ["example"] }]), "EXTENSION_REQUIRED", { actsOn: [] },
    ),
    attestationCase(
      "the first block requires example, which the client does not act on",
      attestationOver([{ ...ENTRY_BLOCK, requires: ["example"] }, TOOLS_BLOCK]), "OK", { actsOn: [] },
    ),
    // a call id is hashed content and a nonce key the verifier's own text (verification.md, Freshness and replay)
    ...(() => {
      const callId = "call-\uFFFF";
      const chain = responseChain([extOf(ENTRY_BLOCK), extOf(TOOLS_BLOCK)], callId);
      return [attestationCase(NONCHARACTER_CASE, attestationOver(BASE_BLOCKS, chain), "OK", { callId })];
    })(),
  ];

  // paztport/session's params and result as they arrive (MCP profile): the server reads the params, exactly a request
  // token plus an optional `_meta`, and the client the result, exactly a reply token plus an optional `_meta`.
  const wellFormed = sessionRequestCases[0]!.requestToken;
  const sessionParamsCase = (name: string, params: Record<string, unknown>, expected: "OK" | "INVALID_PARAMS") => {
    let got: "OK" | "INVALID_PARAMS" = "OK";
    try {
      readSessionParams(params);
    } catch (e) {
      if (!(e instanceof InvalidParams)) throw e;
      got = "INVALID_PARAMS";
    }
    check(`session params ${name}`, got, expected);
    return { name, params, expected };
  };
  const sessionParams = [
    sessionParamsCase("a request token", { request: wellFormed }, "OK"),
    sessionParamsCase("a request token and _meta", { request: wellFormed, _meta: { progressToken: 1 } }, "OK"),
    sessionParamsCase("a member the params do not have", { request: wellFormed, other: 1 }, "INVALID_PARAMS"),
    sessionParamsCase("the request itself", { request: wireRequest }, "INVALID_PARAMS"),
    sessionParamsCase("no request", { _meta: { progressToken: 1 } }, "INVALID_PARAMS"),
    // the request's JCS bytes after a space, which a token never holds
    sessionParamsCase("a request token that does not read", { request: encode(utf8(" " + canonicalize(wireRequest))) }, "INVALID_PARAMS"),
    // a malformed key text is among the request's does-not-read cases
    sessionParamsCase("a request whose clientPolicyKey is malformed", { request: tokenOf({ ...wireRequest, clientPolicyKey: bytesTextOf(ringPolicy) }) }, "INVALID_PARAMS"),
    sessionParamsCase("a request whose clientKeyring holds a malformed key", { request: tokenOf(requestWithKey(otherKeys.bare)) }, "INVALID_PARAMS"),
    sessionParamsCase("a request whose clientKeyring holds a key in a suite no implementation builds", { request: tokenOf(requestWithKey(otherKeys["pi-mldsa44"])) }, "OK"),
  ];
  // the reply of sessionReply's first case, "entry-key form attested", whose check that section pins
  const attestedReply = sessionReply[0]!.replyToken;
  const sessionResultCase = (name: string, result: Record<string, unknown>, expected: "OK" | "MALFORMED_REPLY") => {
    const token = sessionReplyToken(result);
    const got = token !== undefined && readOr(() => readSessionReply(token)) !== undefined ? "OK" : "MALFORMED_REPLY";
    check(`session result ${name}`, got, expected);
    return { name, result, expected };
  };
  const sessionResult = [
    sessionResultCase("a reply token", { reply: attestedReply }, "OK"),
    sessionResultCase("a reply token and _meta", { reply: attestedReply, _meta: { progressToken: 1 } }, "OK"),
    sessionResultCase("a member the result does not have", { reply: attestedReply, other: 1 }, "MALFORMED_REPLY"),
    sessionResultCase("the reply itself", { reply: sessionReply[0]!.reply }, "MALFORMED_REPLY"),
    sessionResultCase("no reply", { _meta: { progressToken: 1 } }, "MALFORMED_REPLY"),
    // the reply's JCS bytes after a space, which a token never holds
    sessionResultCase("a reply token that does not read", { reply: encode(utf8(" " + canonicalize(sessionReply[0]!.reply))) }, "MALFORMED_REPLY"),
    sessionResultCase(
      "a reply whose serverPolicyKey is malformed",
      { reply: sessionReply.find((c) => c.name === "a malformed serverPolicyKey")!.replyToken }, "MALFORMED_REPLY",
    ),
  ];

  const influence = influenceSection({
    A_LABEL, SESSION_ENTRIES, RESULT_HASH,
    recordedCall: recordedCallCase(
      "items under influence, at a verifier that acts on it",
      [{ request: shortRoot, reply: shortRootReply }],
      // in the session (its client root's notAfter is NOW) and 1 ms past it, each with entries that read and with one
      // that does not
      [
        callIn(shortRootReply, NOW, "call-1", { blocks: [INFLUENCE_ORIGIN, influenceHop(SESSION_ENTRIES)] }),
        callIn(shortRootReply, NOW, "call-2", { blocks: [INFLUENCE_ORIGIN, influenceHop([THIRD_PARTY, EMPTY_OWNER])] }),
        callIn(shortRootReply, NOW + 1, "call-3", { blocks: [INFLUENCE_ORIGIN, influenceHop([THIRD_PARTY, EMPTY_OWNER])] }),
        callIn(shortRootReply, NOW + 1, "call-4", { blocks: [INFLUENCE_ORIGIN, influenceHop(SESSION_ENTRIES)] }),
      ],
      { actsOn: [INFLUENCE], allowedExtensions: null },
    ),
  });

  const vectors = {
    about: ABOUT,
    keys,
    otherKeys,
    keyText,
    policies,
    blocks: blocksSection(),
    signingBytes: signingBytesCases,
    signatures,
    prev,
    keyring,
    root: signedRoots,
    verify,
    offline,
    recordedHandshake,
    recordedCall,
    recordedLocalStep,
    responseAttestation,
    sessionParams,
    sessionResult,
    replyCert,
    sessionReply,
    sessionRequirement,
    sessionStatus: sessionStatusCases,
    sessionRequest: sessionRequestCases,
    ...sharedPrimitives(),
    ...mcpBindings(),
    influence,
  };
  checkTokens(vectors);
  return vectors;
}

/** v5.json's text: the built vectors as JSON. */
export function vectorsText(): string {
  const vectors = buildVectors();
  let text = JSON.stringify(vectors, null, 2) + "\n";
  // JSON.stringify prints −2^63 as -9223372036854776000; the file spells it exactly, so a 64-bit reader meets the long
  // it could take it for
  const at = text.indexOf(`"name": ${JSON.stringify(TS_MIN_CASE)}`);
  const printed = `"ts": ${JSON.stringify(-(2 ** 63))},`;
  const ts = text.indexOf(printed, at);
  const next = text.indexOf('"name": ', at + 1);
  if (at < 0 || ts < 0 || (next >= 0 && next < ts)) throw new Error(`no ts in the verify case ${TS_MIN_CASE}`);
  text = text.slice(0, ts) + `"ts": ${TS_MIN_TEXT},` + text.slice(ts + printed.length);
  check("v5.json text", JSON.parse(text), vectors);
  return text;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url) && process.argv.includes("--write")) {
  writeFileSync(VECTORS_JSON, vectorsText());
}
