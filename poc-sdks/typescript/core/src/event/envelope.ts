// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { encode } from "../encoding/b64url.ts";
import { sign, signedBytes, utf8 } from "../crypto/crypto.ts";

/** The event's domain prefix, which opens the signed bytes before the suite's name, so an event signature is never read as a stamp's. */
export const EVENT_DOMAIN = "paztport-event\n";

/** How far an event's `ts` may be from now, either way (ms). */
export const EVENT_WINDOW_MS = 30000;

/** How long a responder remembers an accepted event id (ms): twice the window, so a captured event cannot be replayed while its `ts` is still acceptable. */
export const EVENT_ID_TTL_MS = 2 * EVENT_WINDOW_MS;

/** The signed wrapper around an event on its way to the responder; the signature covers `payload` as sent. */
export type EventEnvelope = { signer: string; payload: string; sig: string };

/**
 * The exact bytes that are signed under a key of `suite`: the domain prefix, the suite's name and a line feed, then
 * the payload string, so the signature covers the text received.
 */
export function eventSigningBytes(payload: string, suite: string): Uint8Array {
  return signedBytes(EVENT_DOMAIN, suite, utf8(payload));
}

/** Wraps the event's text, exactly as given, in an envelope signed as `signer`; a responder reads only an event's JCS text. */
export function signEvent(signer: string, eventJson: string, privateKey: string): EventEnvelope {
  const payload = encode(utf8(eventJson));
  return { signer, payload, sig: encode(sign(privateKey, EVENT_DOMAIN, utf8(payload))) };
}
