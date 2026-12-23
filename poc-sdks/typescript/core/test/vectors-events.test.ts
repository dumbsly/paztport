// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Replays spec/vectors/events.json: the signed bytes of each envelope case, and every verify case against a fresh responder.

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { encode } from "../src/encoding/b64url.ts";
import { canonicalize } from "../src/encoding/jcs.ts";
import { utf8 } from "../src/crypto/crypto.ts";
import { eventSigningBytes, signEvent } from "../src/event/envelope.ts";
import { isAttributable } from "../src/event/attributable.ts";
import { createEventVerifier, type EventOutcome, type EventRefusal } from "../src/event/verifier.ts";

type VerifyCase = {
  name: string;
  /** The responder's keyrings for this case, each service to a key name in `keys`; absent, the file's one keyring. */
  keyrings?: Record<string, string>[];
  earlier: { body: string; now: number }[];
  body: string;
  now: number;
  uses: number;
  expected: { refusal: string | null; event: unknown };
};
const v = JSON.parse(readFileSync(new URL("../../../spec/vectors/events.json", import.meta.url), "utf8"));

function run(c: VerifyCase): EventOutcome {
  const clock = { now: 0 };
  const keyrings = c.keyrings === undefined
    ? [v.responder.keyring]
    : c.keyrings.map((k) => Object.fromEntries(Object.entries(k).map(([svc, name]) => [svc, v.keys[name].pub as string])));
  const verifier = createEventVerifier({ keyrings, allowedSigners: v.responder.allowedSigners, now: () => clock.now });
  for (const e of c.earlier) {
    clock.now = e.now;
    verifier.accept(e.body);
  }
  clock.now = c.now;
  let got: EventOutcome | undefined;
  for (let i = 0; i < c.uses; i++) got = verifier.accept(c.body);
  return got!;
}

describe("event vectors", () => {
  // it.each over a section that had lost its cases would run nothing and pass
  it("each section holds the cases this replay was written for", () => {
    expect([v.envelope.length, v.verify.length, v.attributable.length]).toEqual([3, 88, 32]);
  });

  it.each(v.envelope as any[])("envelope: $name", (c) => {
    // The text signed is the event's JCS text, the only bytes a responder reads as that event.
    expect(canonicalize(c.event)).toBe(c.eventJson);
    const env = signEvent(c.signer, c.eventJson, v.keys[c.signer].priv);
    expect(env.payload).toBe(c.payload);
    expect(encode(eventSigningBytes(env.payload, "ed25519"))).toBe(c.signingBytes);
    expect(env.sig).toBe(c.sig);
    expect(encode(utf8("paztport-event\ned25519\n" + env.payload))).toBe(c.signingBytes);
  });

  it.each(v.verify as VerifyCase[])("verify: $name", (c) => {
    const got = run(c);
    if ("event" in got) {
      expect(c.expected.refusal).toBeNull();
      expect(got.event).toEqual(c.expected.event);
    } else {
      expect(got.refusal).toBe(c.expected.refusal);
      expect(c.expected.event).toBeNull();
    }
  });

  it.each(v.attributable as { name: string; event: any; expected: boolean }[])("attributable: $name", (c) => {
    expect(isAttributable(c.event)).toBe(c.expected);
  });

  it("every refusal and an acceptance each have a case", () => {
    const all: EventRefusal[] = [
      "MALFORMED_ENVELOPE", "SIGNER_NOT_ALLOWED", "UNKNOWN_SIGNER", "BAD_SIGNATURE", "MALFORMED_EVENT", "NO_EVENT_ID", "OUTSIDE_WINDOW", "REPEATED_EVENT_ID",
    ];
    const seen = new Set((v.verify as VerifyCase[]).map((c) => c.expected.refusal ?? "accepted"));
    expect(seen.has("accepted")).toBe(true);
    for (const r of all) expect(seen.has(r), r).toBe(true);
  });
});
