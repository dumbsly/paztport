// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import {
  checkBinding, checkBlocks, checkProof, checkRoute, checkStamps, currentAt, handOverOf, readBlocksToken, readOrUndefined,
  reject,
} from "../internal/chain-checks.ts";
import type { JsonValue } from "../encoding/json.ts";
import type { ExtensionSettings, HandOver } from "./extensions.ts";
import type { NonceCache } from "./nonce.ts";
import type { VerifyResult } from "./reason.ts";
import { isNotAfter } from "../policy/validity.ts";

/** The default call window: how far the last stamp's ts may be from now, either way (check 7). */
export const CALL_MAX_AGE_MS = 5000;
/** The default run lifetime: how long before now the origin's ts may be (check 7). */
export const RUN_MAX_AGE_MS = 1_800_000;
/**
 * How long a nonce cache remembers a key under the default windows: the run's lifetime and the call window together,
 * since a key must be remembered for as long as its origin can still be presented.
 */
export const NONCE_TTL_MS = RUN_MAX_AGE_MS + CALL_MAX_AGE_MS;

/**
 * How long a nonce cache must remember keys for a verifier with these windows: the run's lifetime and the call window
 * together. An origin's stamp is accepted from the call window before its ts to the run's lifetime after it, so a key
 * forgotten sooner could be spent a second time by a last signer that stamps again under the same origin (check 11).
 */
export function nonceTtlFor(callMaxAgeMs: number = CALL_MAX_AGE_MS, runMaxAgeMs: number = RUN_MAX_AGE_MS): number {
  return runMaxAgeMs + callMaxAgeMs;
}

/** The authenticated transport peer, supplied by the transport (e.g. from mTLS): its service name and its address. */
export type Peer = { svc: string; inst: string };

/**
 * What a verifier is handed for one chain: `chain`, `blocks` and `proof` are the tokens received, each read only by the
 * verifier.
 */
export type VerifyInput = {
  /** The chain's token. */
  chain: string;
  /** The binding of what was received, which the last stamp's bind must equal (check 8). */
  expectedBind: string;
  /** The blocks' token, one block per stamp in chain order; null when none was received: every block empty. */
  blocks: string | null;
  /** The route proof's token; null when none was received. One that does not read counts as none (check 8b). */
  proof: string | null;
  /** Who received the chain: the last stamp's rcv must name it. */
  receiver: string;
  /** Whether the route ends at the receiver: true for a call, false for a response, whose receiver is off the sender's route. */
  receiverInRoute: boolean;
  /** The sender the transport authenticated; omitted or null, no peer is checked. */
  peer?: Peer | null;
};

/**
 * A keyring the verifier pins: service name to public key, a key text, verified against its policy key, and its
 * `notAfter` (ms, inclusive). A key that cannot be used is its service's key still, and verifies nothing. It is used only while current; offline, `Infinity` is no window, for a record kind that judges the
 * keyring's window itself.
 */
export type PinnedKeyring = { keys: Readonly<Record<string, string>>; notAfter: number };

/** A signed root the verifier pins: its bytes, its `rootId` and its `notAfter`, as for a pinned keyring. */
export type PinnedRoot = { root: Uint8Array; rootId: string; notAfter: number };

/**
 * What a verifier checks one chain against, besides the chain's own input: the pinned material, the session, the
 * nonce cache and key, the clock and the age limits.
 */
export type VerifierConfig = {
  /** One or more keyrings; only those current at `now` are used. */
  keyrings: readonly PinnedKeyring[];
  /** One or more roots; only those current at `now` are used. */
  roots: readonly PinnedRoot[];
  /** The services a chain may start at (check 2). */
  allowedOrigins: readonly string[];
  /** The session every stamp must carry (check 6), or "" for none. */
  sess: string;
  /** The replay cache the nonce key is checked against and recorded in (check 11). */
  nonces: NonceCache;
  /** This chain's nonce key, as the transport forms it with `nonceKey`. */
  nonceKey: string;
  /** The time to verify at, in ms since the Unix epoch. */
  now: number;
  /**
   * The earlier of the latest keyring notAfter and the latest root notAfter (ms, inclusive; `pinnedNotAfter`), past
   * which nothing verifies; none, or anything but an integer in [0, 2^53 − 1], fails closed.
   */
  policyNotAfter: number | undefined;
  /** The call window in ms; CALL_MAX_AGE_MS when omitted. */
  callMaxAgeMs?: number;
  /** The run lifetime in ms; RUN_MAX_AGE_MS when omitted. */
  runMaxAgeMs?: number;
  /** The extensions this service acts on and the names it carries (checks 9b and 9c, and the hand-over). */
  extensions: ExtensionSettings;
};

/** A verifier's result, and on OK the hand-over: non-null exactly when `ok`. */
export type ChainVerification = VerifyResult & { handOver: HandOver | null };

/** The attribution rule, in one place: with a peer, every result of checks 1 to 12 names it; without one, the chain's own rule stands. */
function blame<R extends VerifyResult>(result: R, peer: Peer | null | undefined): R {
  return peer == null ? result : { ...result, suspectSvc: peer.svc, suspectInst: peer.inst };
}

/** Check 0: the window is an integer in [0, 2^53 − 1] and a finite `now` has not passed it; a non-finite `now` is left to check 7, which fails it as EXPIRED. */
function policyCurrent(cfg: VerifierConfig): boolean {
  return isNotAfter(cfg.policyNotAfter) && !(Number.isFinite(cfg.now) && cfg.now > cfg.policyNotAfter);
}

/** Check 0's refusal: about the verifier's own config, not the request, so it names no suspect, not even a peer; expiry is not the sender's fault. */
const POLICY_EXPIRED: ChainVerification = {
  ok: false, reason: "POLICY_EXPIRED", suspectSvc: "", suspectInst: "", handOver: null,
};

/**
 * A VerifyInput with what the reader gave for each token: its value, or undefined for one that does not read and for no
 * proof. `blocks` is null for no token, which is one empty block per stamp, and undefined for one that does not read
 * as blocks: a caller passes one that reads as JSON `null` as undefined (`readBlocksToken`).
 */
export type VerifyRead = Omit<VerifyInput, "chain" | "blocks" | "proof"> & {
  chain: JsonValue | undefined;
  blocks: JsonValue | undefined | null;
  proof: JsonValue | undefined;
};

/** Checks 1 to 12 in order; the result before attribution. */
function check(input: VerifyRead, cfg: VerifierConfig): ChainVerification {
  // The keyrings and roots current at now, once; a non-finite now expires none, and check 7 refuses it.
  const keyrings = currentAt(cfg.keyrings, cfg.now);
  const roots = currentAt(cfg.roots, cfg.now);

  // 1-6. Parse, origin, signatures and links, receivers, shared rid, session.
  const stamps = checkStamps(input.chain, { ...cfg, keyrings }, { receiver: input.receiver });
  if (typeof stamps === "string") {
    return reject(stamps);
  }
  const first = stamps[0]!;
  const last = stamps[stamps.length - 1]!;

  // 7. Freshness: the call stamp is recent; the run (origin) is not too old nor from the future.
  const callMax = cfg.callMaxAgeMs ?? CALL_MAX_AGE_MS;
  const runMax = cfg.runMaxAgeMs ?? RUN_MAX_AGE_MS;
  if (![cfg.now, callMax, runMax].every(Number.isFinite)) {
    return reject("EXPIRED");
  }
  if (Math.abs(cfg.now - last.ts) > callMax || cfg.now - first.ts > runMax || first.ts - cfg.now > callMax) {
    return reject("EXPIRED");
  }

  // 8. Binding.
  const bound = checkBinding(last, input.expectedBind);
  if (bound !== undefined) {
    return reject(bound);
  }

  // 8b. The proof received is the one its stamp signed for, before the blocks, the peer and the nonce.
  const matched = checkProof(stamps, input.receiverInRoute, input.proof);
  if (typeof matched === "string") {
    return reject(matched);
  }

  // 9a-9c. The blocks.
  const blocks = checkBlocks(stamps, input.blocks, cfg.extensions, true);
  if (typeof blocks === "string") {
    return reject(blocks);
  }

  // 10. The transport peer is the last signer, before the nonce is spent.
  if (input.peer != null && input.peer.svc !== last.svc) {
    return reject("PEER_MISMATCH");
  }

  // 11. Replay. A cache that forgets sooner than the run's lifetime and the call window together could forget a key
  // while its origin is still accepted, so it fails closed, before spending the nonce.
  if (!(cfg.nonces.ttlMs >= nonceTtlFor(callMax, runMax)) || cfg.nonces.seenBefore(cfg.nonceKey, cfg.now)) {
    return reject("REPLAY");
  }

  // 12. Route proven against a current root, ending at the receiver only when it is on the route.
  const routed = checkRoute(stamps, input.receiverInRoute, matched.proof, roots);
  return { ...routed, handOver: routed.ok ? handOverOf(stamps, blocks, cfg.extensions) : null };
}

/**
 * Verifies a chain received live, in the spec's live order (verification.md, The live order). The first failure is
 * the result:
 * 0. now is at most `cfg.policyNotAfter` (POLICY_EXPIRED), before any token is read: past it no keyring, or no
 *    root, says any longer what the policy owner allows, so no later check means anything; it names no one, peer
 *    included. The checks after it use only the keyrings and roots current at now (now ≤ their notAfter);
 * 1. the chain's token reads, as stamps each of the STAMP_VERSION with exactly a stamp's members (CHAIN_MISSING);
 * 2. the origin's service is allowed (BAD_ORIGIN);
 * 3. each stamp is signed under one of the keys the current keyrings give its service, and links to the one
 *    before, over the whole chain (BAD_SIGNATURE, BROKEN_LINK);
 * 4. then each stamp's rcv addresses the next stamp's svc, naming it or an operation of it, and the last's is
 *    `input.receiver` (BINDING_MISMATCH);
 * 5. every stamp carries the origin's rid (RID_MISMATCH);
 * 6. every stamp is in the session (SESSION_UNKNOWN);
 * 7. the last stamp is within the call window of now, and the origin within the run's lifetime (EXPIRED);
 * 8. the last stamp binds `expectedBind` (BINDING_MISMATCH);
 * 8b. the stamp whose rcv ends the route, the last when `receiverInRoute` and otherwise the one before it, holds the
 *    commitment of the proof received, or "" when none was or it does not read; a chain with no such stamp fails
 *    (PROOF_MISMATCH), so a request whose proof was dropped or altered on the way spends no nonce key;
 * 9a. the blocks' token reads as blocks, one per stamp, each matching its stamp's ext; no token is one empty block per
 *    stamp (EXTENSION_MISMATCH);
 * 9b. with an allowed list, every name in any block's items or requires is in it (EXTENSION_NOT_ALLOWED);
 * 9c. every name the last block requires is one the service acts on, unless the settings are a recorded response's
 *    (EXTENSION_REQUIRED);
 * 10. with a peer, `peer.svc` is the last stamp's svc (PEER_MISMATCH), so a request sent again by another peer spends
 *    no nonce key;
 * 11. its nonce key is new to the cache, which remembers keys for at least the run's lifetime and the call window
 *    together (REPLAY);
 * 12. the route, the first service then each rcv (the last only when `receiverInRoute`), is proven by the
 *     proof received against a current root with the proof's rootId (PATH_NOT_ALLOWED).
 * With a peer, every result of checks 1 to 12 names it as the suspect; without one, only OK and a call's
 * PATH_NOT_ALLOWED name the last stamp, and a response's PATH_NOT_ALLOWED names no one. On
 * OK the result holds the hand-over: for each name the service acts on, one entry per stamp in
 * chain order, the stamp's svc and the items its block holds under the name, or null when it does not name it.
 * Never throws for anything in its input, the tokens and the peer included. Its config is the caller's own, and
 * `cfg.extensions` comes only from `extensionSettings` or `recordExtensionSettings`.
 */
export function verifyChain(input: VerifyInput, cfg: VerifierConfig): ChainVerification {
  if (!policyCurrent(cfg)) return { ...POLICY_EXPIRED };
  return verifyChainRead(
    {
      ...input,
      chain: readOrUndefined(input.chain),
      blocks: readBlocksToken(input.blocks),
      proof: readOrUndefined(input.proof),
    },
    cfg,
  );
}

/**
 * verifyChain on what the reader gave for each token, for a caller that has read them already. Internal: index.ts
 * does not export it.
 */
export function verifyChainRead(input: VerifyRead, cfg: VerifierConfig): ChainVerification {
  if (!policyCurrent(cfg)) return { ...POLICY_EXPIRED };
  return blame(check(input, cfg), input.peer);
}
