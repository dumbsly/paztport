// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import type { SignedRoot } from "../policy/root.ts";
import type { ReplyCert } from "./reply-cert.ts";
import {
  deriveSessionId, newNonce, opensSession, sessionStatus, signSessionReply, type SessionReply, type SessionRequest,
} from "./session.ts";

/** What a server answers a handshake with: its own policy material and the entry service's private key, which signs the reply. */
export type ReplySource = {
  signedRoot: SignedRoot;
  policyPublicKey: string;
  keyring: Record<string, string>;
  /** The policy key's signature over `keyring` and `keyringNotAfter`. */
  keyringSig: string;
  keyringNotAfter: number;
  /** The policy key's certificate for the entry's key. */
  replyCert: ReplyCert;
  /** The entry service's private key. */
  entryPrivateKey: string;
};

/** Which sessions a server opens attested, and what an unsafe one refuses. */
export type ReplyRules = {
  /** The client policy keys this server opens attested sessions for; empty means every session is unsafe. */
  pinnedClientKeys: readonly string[];
  /** Tools refused in an unsafe session, named in the reply. */
  disabledWhenUnsafe: readonly string[];
  /** The extensions this server acts on, named in the reply in either status; each call states them. */
  extensions: readonly string[];
};

/**
 * Thrown for a request that reads and opens no session (spec sessions.md, The request): a server answers it with a
 * JSON-RPC error other than -32601 and -32602, over HTTP `400 NO_SESSION`, and keeps its current session.
 */
export class NoSession extends Error {}

/**
 * The reply to a handshake, in the entry-key form and signed by the entry's key. "attested" is said only after
 * sessionStatus's checks at `now`: an expired client root or keyring makes the session unsafe, and so does
 * this server's own root or keyring once it has expired, so a server left running past its material degrades to
 * unattested sessions rather than stopping. The session id binds both nonces; the server's is fresh. Throws NoSession,
 * opening no session, for a request that opens none (`opensSession`): a nonce that is not 16 bytes, or a client root whose
 * `sig` is not canonical base64url. A client root signature of the wrong length is no such request: it does not
 * verify, and the session is unsafe.
 */
export function buildSessionReply(source: ReplySource, request: SessionRequest, rules: ReplyRules, now: number): SessionReply {
  if (!opensSession(request)) {
    throw new NoSession("the request opens no session: its nonce is not 16 bytes, or its client root's sig is not canonical base64url");
  }
  const status = sessionStatus(request, source.signedRoot, source.keyringNotAfter, source.policyPublicKey, rules.pinnedClientKeys, now);
  const serverNonce = newNonce();
  const sess = deriveSessionId(request.clientRoot?.sig ?? null, source.signedRoot.sig, request.nonce, serverNonce, {
    clientPolicyKey: request.clientPolicyKey,
    clientKeyring: request.clientKeyring,
  });
  return signSessionReply(
    {
      serverRoot: source.signedRoot,
      serverPolicyKey: source.policyPublicKey,
      serverKeyring: source.keyring,
      serverKeyringSig: source.keyringSig,
      serverKeyringNotAfter: source.keyringNotAfter,
      serverReplyCert: source.replyCert,
      nonce: serverNonce,
      sess,
      status,
      disabled: status === "unsafe" ? [...rules.disabledWhenUnsafe] : [],
      extensions: [...rules.extensions].sort(),
    },
    source.entryPrivateKey,
  );
}
