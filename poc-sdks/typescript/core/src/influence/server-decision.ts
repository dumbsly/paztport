// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import type { StampItems } from "../verify/extensions.ts";
import type { InfluenceClass } from "./influence.ts";
import { guardedWriteRefused, shapedOnlyByTrusted, type InfluenceFact } from "./influence-rule.ts";
import { readRequestInfluence } from "./request.ts";

/**
 * What the influence rule sees in an attested session: the request's influence plus every class this server served
 * in the session. A served class carries no owner. The union only adds facts, so the server is stricter, never
 * looser, than the harness: a client that fails to record a private (or third-party) label cannot launder it past
 * the rule.
 */
function contextInfluence(request: readonly InfluenceFact[], served: Iterable<InfluenceClass>): InfluenceFact[] {
  return [...request, ...[...served].map((cls) => ({ cls }))];
}

/**
 * The decision of a server that acts on influence on a call that verified in an attested session (spec sessions.md,
 * The server decision, steps 2 and 3), given `stamps`, the items the verifier handed on under `influence`, one entry
 * per stamp in chain order. First every item must read as an entry: one that does not gives readRequestInfluence's
 * code, with the signer of the first block holding one, for the operator's log, since the code names no one. Only
 * then are the call's writes decided, over the entries and the classes `served` in the session (spec influence.md,
 * Over MCP). A write into the server's trusted records is decided by the trusted-records rule: a chain was handed
 * on, every stamp of it names influence, and no content held is untrusted. A write to a public destination is
 * decided by the every-stamp rule and then the owner-aware rule. With no stamp handed on, a public write is decided
 * over what the server served, and a trusted record is never written (What the rules read). A call that is both
 * must pass both: today the first rule refuses whatever the second does, and both are applied so that neither
 * depends on the other staying so. Anything else is allowed.
 */
export function decideVerifiedCall(
  stamps: readonly StampItems[],
  opts: {
    isWrite: boolean;
    publicDestination: boolean;
    /**
     * Whether the call writes into the server's trusted records: the server's own word, from what it would write
     * with the call's arguments resolved as it applies them. Such a call is a write whatever `isWrite` says.
     */
    trustedRecord: boolean;
    /** Every class of a result this server has returned in the session, verified or not. */
    served: Iterable<InfluenceClass>;
    destinationOwner?: string;
  },
): { verdict: "OK" | "INFLUENCE_DENIED" } | { verdict: "INFLUENCE_MISMATCH"; signer: string } {
  const read = readRequestInfluence(stamps);
  if (!read.reads) {
    return { verdict: read.reason, signer: read.signer };
  }
  const publicWrite = (opts.isWrite || opts.trustedRecord) && opts.publicDestination;
  if (!opts.trustedRecord && !publicWrite) {
    return { verdict: "OK" };
  }
  const facts = contextInfluence(read.entries, opts.served);
  const refused =
    (opts.trustedRecord && !(stamps.length > 0 && read.everyStampNames && shapedOnlyByTrusted(facts))) ||
    (publicWrite && guardedWriteRefused(read.everyStampNames, facts, opts.destinationOwner));
  return { verdict: refused ? "INFLUENCE_DENIED" : "OK" };
}

/**
 * The decision of a server that acts on influence on a call it did not verify because the session is unsafe or
 * there is none (spec influence.md, Over MCP): such a call never qualifies to write a trusted record, so a write
 * into the server's trusted records is refused, whether or not its tool is disabled when unsafe. Anything else is
 * left to the server's gate (decideServerCall).
 */
export function decideUnattestedCall(opts: { trustedRecord: boolean }): "OK" | "UNSAFE_SESSION" {
  return opts.trustedRecord ? "UNSAFE_SESSION" : "OK";
}
