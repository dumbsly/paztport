// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import {
  bindResponse,
  bindResult,
  buildSessionReply,
  checkOwnMaterial,
  commitBlock,
  commitProof,
  decideServerCall,
  decideUnattestedCall,
  decideVerifiedCall,
  decode,
  describeNotAfter,
  describeOwnMaterialProblem,
  earliestNotAfter,
  ED25519,
  EMPTY_BLOCK,
  expiryWarnings,
  INFLUENCE,
  influenceBlock,
  isKeyText,
  isUsablePublicKey,
  keyPairMatches,
  newContentId,
  NonceCache,
  NONCE_TTL_MS,
  prevOf,
  privateKeyProblem,
  proofMembers,
  provesPath,
  readSessionRequest,
  signStamp,
  suiteOf,
  verifyReplyCert,
  writeToken,
  type Block,
  type ExtensionSettings,
  type HandOver,
  type InfluenceClass,
  type JsonValue,
  type MerkleProof,
  type ReasonCode,
  type ReplyCert,
  type ResponseAttestation,
  type SessionRequest,
  type SignedRoot,
} from "@paztport/core";
import { bindMcpCall } from "./binding.ts";
import { META_ATTESTATION, META_VERDICT } from "./meta.ts";
import { verifyCall } from "./verify-call.ts";

/**
 * What an MCP server attests with: its policy, its signing keys and the route its responses travel. It holds no
 * policy private key: session replies are signed by the entry's key (`hops[0]`), under `keyringSig` and `replyCert`.
 */
export type ServerPolicy = {
  policyPublicKey: string;
  /** Each hop's private key, by service name. */
  signingKeys: Record<string, string>;
  keyring: Record<string, string>;
  /** The policy key's signature over `keyring` and `keyringNotAfter`. */
  keyringSig: string;
  /** The keyring's window, which the keyring's signature covers; replies carry it as `serverKeyringNotAfter`. */
  keyringNotAfter: number;
  /** The policy key's certificate for the entry's key; checkServerPolicy refuses one that is not for `hops[0]`'s keyring key or has expired. */
  replyCert: ReplyCert;
  signedRoot: SignedRoot;
  /** Proof for the route `<entry>/<tools>` of `hops`. */
  routeProof: MerkleProof;
  inst: string;
  /** The services that sign each response, in chain order: the entry that took the call, then the one that ran it. */
  hops: readonly [entry: string, tools: string];
  /** The server id clients name in their receiver, `mcp:<serverId>.<tool>`. */
  serverId: string;
  /**
   * The client policy keys this server opens attested sessions for; empty means every session is unsafe.
   * checkServerPolicy refuses one that is not a key text or is an `ed25519` key text whose bytes are not a public
   * key; one in a suite this SDK does not implement is kept, and its sessions open unsafe (`unusablePinnedClientKeys`).
   */
  pinnedClientKeys: readonly string[];
  /** The services whose origin stamp a call chain may start with, the client's origin names; required and non-empty, with no default. */
  clientOrigins: readonly string[];
};

/**
 * The session a server holds for its connection, from the last handshake: one per connection, replaced by the next
 * handshake.
 */
export type Session = {
  /** The session id. */
  sess: string;
  /** Whether calls in it are verified ("attested") or not ("unsafe"), as the handshake reply said. */
  status: "attested" | "unsafe";
  /** The client's handshake request: its root, policy key and keyring, which the session's calls verify against. */
  request: SessionRequest;
  /** The session's own replay cache, which a new handshake replaces. */
  nonces: NonceCache;
  /**
   * Every class of a result this server has returned in this session, whether or not its call verified (sticky; spec
   * influence.md, Over MCP); empty unless it acts on influence. handleToolCall records it.
   */
  served: Set<InfluenceClass>;
};

/**
 * Tools refused in an unsafe session. A tool left out of this list runs ungated in unsafe sessions,
 * where no influence rule applies; a server's default should list every write tool.
 */
export type SessionRules = { disabledWhenUnsafe: string[] };

/**
 * A call check's verdict; `caller` is the verified call's last signer, "" when the call did not verify, and
 * `handOver` the items under each extension the server acts on, exactly when it did. `suspectSvc` and `suspectInst`
 * are the chain verifier's own, for the server's logs and events: the last signer for OK and for
 * CLIENT_PATH_NOT_ALLOWED, which is reached only with the proof that signer committed to, and "" for any other
 * refusal, since an MCP server passes no peer.
 */
export type ServerCallCheck = {
  reason: ReasonCode;
  suspectSvc: string;
  suspectInst: string;
  rid: string;
  callId: string;
  handOver: HandOver | null;
  caller: string;
  session: Session;
};

/** What the server knows about a tools/call that its tool table, not the protocol, supplies. */
export type ToolCallFacts = {
  /** Whether the tool writes. */
  isWrite: boolean;
  /** Whether the write's destination is public. */
  publicDestination: boolean;
  /** The destination's owner, when the influence rule is owner-aware. */
  destinationOwner?: string;
  /**
   * Whether the call writes into the server's trusted records (spec influence.md, Trusted records): decided from
   * what the server would itself write, with the arguments resolved as it applies them, never from what the call
   * says of itself. Read only by a server that acts on influence.
   */
  trustedRecord: boolean;
};

/** The two modes the protocol defines: a refusal is enforced, or only noted on a result that runs anyway. */
export type ToolCallMode = "enforce" | "audit";

/** The result of a call the server refused: it carries the reason and nothing else (no attribution). */
export type RefusedToolResult = {
  content: [{ type: "text"; text: string }];
  isError: true;
  _meta: Record<string, string>;
};

/**
 * What `run` returns: the tool's result, the class of the content it holds, and anything the caller wants back. `cls`
 * is required exactly for a call in an attested session at a server that acts on influence, verified or not: the
 * server records it among the classes it served, and labels the response with it when it attests one. There a result
 * without it makes handleToolCall throw, after the tool has run; in an unsafe session, and at a server that does not
 * act on influence, it is not read. `owner` is whose data the content is, which the label of an attested response
 * then carries: the server takes it from its own records of what it served, never from the content, and an empty one
 * makes the attestation throw, after the tool has run as for a result with no class (spec influence.md, Content
 * labels). The classes served keep no owner.
 */
export type ToolRun<R, D = undefined> = { result: R; cls?: InfluenceClass; owner?: string; detail?: D };

/** What handleToolCall decided and did. `verified` is the call check when the chain verified, else null; a call that ran carries `run`'s `detail`. */
export type ToolCallOutcome<R, D = undefined> =
  | { ran: false; result: RefusedToolResult; verdict: ReasonCode; verified: ServerCallCheck | null }
  | { ran: true; result: R; verdict: ReasonCode; verified: ServerCallCheck | null; detail: D };

/** The result for a refused call: its verdict token, `{reason}`. */
export function refusedToolResult(reason: string): RefusedToolResult {
  return {
    content: [{ type: "text", text: `Paztport refused this call: ${reason}` }],
    isError: true,
    _meta: { [META_VERDICT]: writeToken({ reason }) },
  };
}

/** Thrown for a malformed request; an MCP server answers it with -32602 Invalid params. The message names the bad field. */
export class InvalidParams extends Error {}

/**
 * Reads paztport/session params: exactly a `request`, the request's token, plus an optional `_meta`, which MCP allows
 * on every request and which is ignored. Throws InvalidParams for any other member, a `request` that is missing or not
 * a string, or one that does not read (readSessionRequest). The message names a member the params or the request lack
 * or hold wrongly, never a value the client sent.
 */
export function readSessionParams(params: unknown): SessionRequest {
  if (typeof params !== "object" || params === null || Array.isArray(params)) {
    throw new InvalidParams("not an object");
  }
  if (!Object.hasOwn(params, "request")) throw new InvalidParams("no member request");
  for (const name of Object.keys(params)) {
    if (name !== "request" && name !== "_meta") throw new InvalidParams("a member the params do not define");
  }
  const request = (params as Record<string, unknown>).request;
  if (typeof request !== "string") throw new InvalidParams("member request is not a string");
  try {
    return readSessionRequest(request);
  } catch (e) {
    throw new InvalidParams((e as Error).message);
  }
}

/**
 * A server's own private key it cannot sign with is an error at start-up (spec wire.md, Suites), told apart from a
 * key that is not its keyring key: the message names the setting and why, and never the key.
 */
function refuseUnusable(svc: string, privateKey: unknown): void {
  const problem = typeof privateKey === "string" ? privateKeyProblem(privateKey) : null;
  if (problem !== null) throw new Error(`server policy refused: signingKeys[${svc}] cannot be used: ${problem}`);
}

/**
 * Judges each pinned client policy key, and returns the places, as indexes of `pinned`, of those kept though this SDK
 * cannot use them: each is a key text in a signature suite the SDK does not implement, which a server may pin while
 * a client rolls a suite out. Nothing verifies under such a key, so every session of its client opens unsafe;
 * McpServerSession passes one message for each to its `warn` at construction. Throws, naming the place and never
 * the text, for a pin under which no session could ever be attested: one that is not a key text, as a key an earlier
 * wire version wrote is, or one in a suite the SDK implements whose bytes are not a public key of it (a private key's
 * text, say); and for a `pinned` that is not a list.
 */
export function unusablePinnedClientKeys(pinned: readonly string[]): number[] {
  if (!Array.isArray(pinned)) throw new Error("pinnedClientKeys must be a list of client policy keys");
  const unusable: number[] = [];
  pinned.forEach((pin, i) => {
    if (!isKeyText(pin)) {
      throw new Error(
        `pinnedClientKeys[${i}] is not a key text (<suite>.<base64url>): a key that names no signature suite was written for an earlier wire version`,
      );
    }
    if (isUsablePublicKey(pin)) return;
    if (suiteOf(pin) === ED25519) {
      throw new Error(`pinnedClientKeys[${i}] is in the suite ${ED25519} and its bytes are not a public key of it`);
    }
    unusable.push(i);
  });
  return unusable;
}

/**
 * Throws an Error naming the fault unless `policy` can serve at `now`: the keyring is signed by `policyPublicKey`
 * over `keyringNotAfter`, holds only key texts, and is current; each of `signingKeys[hops[0]]` and
 * `signingKeys[hops[1]]` is a private key this SDK can sign with; `signingKeys[hops[0]]` is the entry's keyring key; `replyCert` verifies under
 * `policyPublicKey`, is for `hops[0]` and that key, and has not expired; the root is signed by `policyPublicKey` over
 * its `notAfter`, and current; the keyring has its own key for `hops[1]` and `signingKeys[hops[1]]` matches
 * it; `clientOrigins` names at least one origin service, each a non-empty string; each of `pinnedClientKeys` is a key
 * a session could be attested under, or in a suite this SDK does not implement (`unusablePinnedClientKeys`); and
 * `routeProof` proves `hops[0]/hops[1]` against the root. The keyring and root checks are core's checkOwnMaterial; the rest is this
 * server's. McpServerSession calls it on construction.
 */
export function checkServerPolicy(policy: ServerPolicy, now: number): void {
  const entry = policy.hops[0];
  const tools = policy.hops[1];
  if (!Array.isArray(policy.clientOrigins) || policy.clientOrigins.length === 0 || !policy.clientOrigins.every((o) => typeof o === "string" && o !== "")) {
    throw new Error("server policy refused: clientOrigins must name at least one origin service");
  }
  const own = checkOwnMaterial(policy, now);
  const refuseOwn = (subject: "keyring" | "root"): void => {
    const problem = own.find((p) => p.subject === subject);
    if (problem !== undefined) {
      throw new Error(`server policy refused: ${describeOwnMaterialProblem(problem)}`);
    }
  };
  refuseOwn("keyring");
  if (!Object.hasOwn(policy.keyring, entry)) {
    throw new Error(`server policy refused: the keyring has no key for the entry ${entry}`);
  }
  const entryKey = policy.keyring[entry]!;
  const signingKey = Object.hasOwn(policy.signingKeys, entry) ? policy.signingKeys[entry] : undefined;
  refuseUnusable(entry, signingKey);
  if (typeof signingKey !== "string" || !keyPairMatches(signingKey, entryKey)) {
    throw new Error(`server policy refused: signingKeys[${entry}] is not the entry's keyring key`);
  }
  const cert = policy.replyCert;
  if (!verifyReplyCert(cert, policy.policyPublicKey)) {
    throw new Error("server policy refused: replyCert is not signed by policyPublicKey");
  }
  if (cert.svc !== entry) {
    throw new Error(`server policy refused: replyCert is for ${cert.svc}, not the entry ${entry}`);
  }
  if (cert.key !== entryKey) {
    throw new Error("server policy refused: replyCert names a key other than the entry's keyring key");
  }
  if (now > cert.notAfter) {
    throw new Error(`server policy refused: replyCert expired at ${describeNotAfter(cert.notAfter)}`);
  }
  refuseOwn("root");
  const root = policy.signedRoot;
  if (!Object.hasOwn(policy.keyring, tools)) {
    throw new Error(`server policy refused: the keyring has no key for the tools hop ${tools}`);
  }
  const toolsKey = Object.hasOwn(policy.signingKeys, tools) ? policy.signingKeys[tools] : undefined;
  refuseUnusable(tools, toolsKey);
  if (typeof toolsKey !== "string" || !keyPairMatches(toolsKey, policy.keyring[tools]!)) {
    throw new Error(`server policy refused: signingKeys[${tools}] is not the tools hop's keyring key`);
  }
  let rootBytes: Uint8Array;
  try {
    rootBytes = decode(root.root);
  } catch {
    throw new Error("server policy refused: the root is not valid base64url");
  }
  if (!provesPath(policy.routeProof, `${entry}/${tools}`, rootBytes, root.rootId)) {
    throw new Error(`server policy refused: the route proof for ${entry}/${tools} does not prove against the root`);
  }
  try {
    unusablePinnedClientKeys(policy.pinnedClientKeys);
  } catch (e) {
    throw new Error(`server policy refused: ${(e as Error).message}`);
  }
}

/**
 * The class of a result returned in an attested session, from what `run` returned: a server that acts on influence
 * records every class it serves there and labels every response it attests (spec influence.md, Content labels and
 * Over MCP), so it throws for none; one that does not keeps no class.
 */
function resultClass(extensions: ExtensionSettings, cls: InfluenceClass | undefined): InfluenceClass | undefined {
  if (!extensions.actsOn.has(INFLUENCE)) return undefined;
  if (cls === undefined) {
    throw new Error(
      "a server that acts on influence needs the class of every result in an attested session: none given",
    );
  }
  return cls;
}

/**
 * Handles a tools/call end to end, in the order of the server decision (spec sessions.md, The server decision). In an
 * attested session the call's chain is verified (checkCall), and a call that fails is refused with its code. A server
 * that acts on influence then decides a call that verified by decideVerifiedCall, over the items handed on under
 * `influence`, the facts given and the session's served classes: an item that does not read is INFLUENCE_MISMATCH,
 * and the signer of its block goes to the server's `warn`, since the code names no one. In an unsafe session, or with
 * none, such a server refuses a write into its trusted records (decideUnattestedCall). Then decideServerCall applies
 * the unsafe-session gate. In enforce a verdict other than OK gives an `isError` result carrying the verdict token of
 * `{reason}` and `run` is not called; in audit `run` is called anyway and its result carries the verdict token of
 * `{reason, audit: true}`. `run` gets the verdict and returns the result, with the class of its content (`ToolRun`).
 * At a server that acts on influence, the class of every result returned in an attested session joins the session's
 * served classes, whether or not the call verified. Only a verified call's result is attested; an unsafe session's,
 * or one whose chain failed, is returned unattested. A null `server` is a deployment with no Paztport material: no
 * handshake, so every call is in an unsafe session under `rules`. The `off` switch is not a protocol mode; a
 * deployment that has one does not call this.
 */
export async function handleToolCall<R extends Record<string, unknown> & { _meta?: Record<string, unknown> }, D = undefined>(
  server: McpServerSession | null,
  rules: SessionRules,
  params: Record<string, unknown>,
  facts: ToolCallFacts,
  mode: ToolCallMode,
  run: (ctx: { verdict: ReasonCode }) => ToolRun<R, D> | Promise<ToolRun<R, D>>,
): Promise<ToolCallOutcome<R, D>> {
  const name = typeof params.name === "string" ? params.name : "";
  const sess = server?.session();
  const attested = sess?.status === "attested";
  const actsOnInfluence = server !== null && server.extensions.actsOn.has(INFLUENCE);
  let verdict: ReasonCode = "OK";
  let call: ServerCallCheck | null = null;
  if (server !== null && attested) {
    call = server.checkCall(params);
    verdict = call.reason;
    if (verdict === "OK" && actsOnInfluence) {
      // A verified call at a server that acts on influence is always handed its items, so none is a fault in this
      // SDK: it throws, never defaults to [], which would read as a chain whose every stamp names influence.
      const stamps = call.handOver?.get(INFLUENCE);
      if (stamps === undefined) {
        throw new Error("a verified call's hand-over holds no influence, which the server acts on");
      }
      const decided = decideVerifiedCall(stamps, {
        isWrite: facts.isWrite,
        publicDestination: facts.publicDestination,
        trustedRecord: facts.trustedRecord,
        served: sess?.served ?? [],
        ...(facts.destinationOwner !== undefined ? { destinationOwner: facts.destinationOwner } : {}),
      });
      if (decided.verdict === "INFLUENCE_MISMATCH") {
        server.warn(`paztport: INFLUENCE_MISMATCH: the block signed by ${decided.signer} holds a bad entry`);
      }
      verdict = decided.verdict;
    }
  }
  if (verdict === "OK" && !attested && actsOnInfluence) {
    verdict = decideUnattestedCall({ trustedRecord: facts.trustedRecord });
  }
  if (verdict === "OK") {
    verdict = decideServerCall({ tool: name, attested, disabledWhenUnsafe: rules.disabledWhenUnsafe });
  }
  const verified = call !== null && call.reason === "OK" ? call : null;
  if (verdict !== "OK" && mode === "enforce") {
    return { result: refusedToolResult(verdict), verdict, ran: false, verified };
  }
  const { result, cls, owner, detail } = await run({ verdict });
  // Served, verified or not (spec influence.md, Over MCP): the two differ only in audit mode, where a call that failed
  // verification runs. `sess` is the session the call arrived in, though a handshake may have replaced it since.
  const served = server !== null && attested ? resultClass(server.extensions, cls) : undefined;
  if (served !== undefined) sess!.served.add(served);
  const noted: R =
    verdict !== "OK" ? { ...result, _meta: { ...result._meta, [META_VERDICT]: writeToken({ reason: verdict, audit: true }) } } : result;
  if (server === null || verified === null) {
    return { result: noted, verdict, ran: true, verified, detail: detail as D };
  }
  const args = params.arguments ?? {};
  const { rid, callId, caller } = verified;
  const attestedResult = server.attest(verified.session, noted, { rid, callId, name, args, caller }, served, owner);
  return { result: attestedResult, verdict, ran: true, verified, detail: detail as D };
}

/** The server side of one MCP connection: its paztport/session handshake, call checks and response stamps. */
export class McpServerSession {
  /**
   * The extensions this server acts on and carries: its calls are verified with them, its replies list `actsOn`, and
   * everything it does for influence it does exactly when `actsOn` holds `influence`.
   */
  readonly extensions: ExtensionSettings;
  /**
   * Where the server's operator messages go: expiry warnings, each pinned client key in a suite this SDK does not
   * implement, and the signer of a block whose item does not read.
   */
  readonly warn: (message: string) => void;
  private readonly policy: ServerPolicy;
  private readonly rules: SessionRules;
  private readonly now: () => number;
  private current: Session | undefined;

  /**
   * Throws, as checkServerPolicy does at `now()`, for a policy whose replies no client would accept. Then passes each
   * expiryWarnings message to `warn`, by default `console.error` (stderr: a stdio server's stdout carries the protocol),
   * and one message for each pinned client key in a suite this SDK does not implement, naming its place and suite.
   * `extensions` comes from extensionSettings: NO_EXTENSIONS for a server that acts on none.
   */
  constructor(
    policy: ServerPolicy,
    rules: SessionRules,
    extensions: ExtensionSettings,
    now: () => number,
    warn: (message: string) => void = console.error,
  ) {
    checkServerPolicy(policy, now());
    for (const message of expiryWarnings(policy, now())) warn(message);
    for (const i of unusablePinnedClientKeys(policy.pinnedClientKeys)) {
      warn(
        `paztport: pinnedClientKeys[${i}] is in the signature suite ${suiteOf(policy.pinnedClientKeys[i]!)}, which this SDK does not implement: ` +
          "nothing verifies under it, so every session under it opens unsafe",
      );
    }
    this.policy = policy;
    this.rules = rules;
    this.extensions = extensions;
    this.now = now;
    this.warn = warn;
  }

  /**
   * Handles a paztport/session handshake, whose params are read by readSessionParams, and answers with the reply's
   * token as `{reply}`. There is one session per connection: a new handshake replaces the current session (its
   * keyring, nonces and served classes), so calls signed for the old session are refused afterwards. Malformed params
   * throw InvalidParams (JSON-RPC -32602), and a request that reads and opens no session throws core's NoSession,
   * which the host answers with a JSON-RPC error other than -32601 and -32602; each leaves the current session in
   * place. The reply is in the entry-key form, signed by the
   * entry's key. "attested" is said only after sessionStatus's checks, at `now()`: an expired client root or keyring
   * makes the session unsafe, and so does this server's own root or keyring once it has expired, so a server left
   * running past its material degrades to unattested sessions rather than stopping. A request whose client root or
   * keyring has no `notAfter` is malformed. The reply carries the keyring's window as `serverKeyringNotAfter`, and
   * lists the extensions this server acts on, in either status.
   */
  openSession(params: unknown): { reply: string } {
    const request = readSessionParams(params);
    const reply = buildSessionReply(
      { ...this.policy, entryPrivateKey: this.policy.signingKeys[this.policy.hops[0]]! },
      request,
      {
        pinnedClientKeys: this.policy.pinnedClientKeys,
        disabledWhenUnsafe: this.rules.disabledWhenUnsafe,
        extensions: [...this.extensions.actsOn],
      },
      this.now(),
    );
    const { sess, status } = reply;
    const token = writeToken(reply);
    this.current = { sess, status, request, nonces: new NonceCache(NONCE_TTL_MS), served: new Set() };
    return { reply: token };
  }

  session(): Session | undefined {
    return this.current;
  }

  /**
   * Verifies a tools/call params object against the current attested session's client policy, until the earlier of
   * the client root's and keyring's windows (POLICY_EXPIRED after it), with this server's extension settings; a
   * verified call returns the hand-over.
   */
  checkCall(params: Record<string, unknown>): ServerCallCheck {
    const session = this.current;
    if (session === undefined || session.status !== "attested" || session.request.clientRoot === null) {
      throw new Error("checkCall needs an attested session");
    }
    let root: Uint8Array;
    try {
      root = decode(session.request.clientRoot.root);
    } catch {
      return { reason: "CHAIN_MISSING", suspectSvc: "", suspectInst: "", rid: "", callId: "", handOver: null, caller: "", session };
    }
    // the session's one client keyring and root, each held to the session's policy window
    const policyNotAfter = earliestNotAfter(session.request.clientRoot.notAfter, session.request.clientKeyringNotAfter);
    const v = verifyCall(params, { serverId: this.policy.serverId }, {
      keyrings: [{ keys: session.request.clientKeyring, notAfter: policyNotAfter }],
      roots: [{ root, rootId: session.request.clientRoot.rootId, notAfter: policyNotAfter }],
      allowedOrigins: this.policy.clientOrigins,
      sess: session.sess,
      nonces: session.nonces,
      now: this.now(),
      policyNotAfter,
      extensions: this.extensions,
    });
    const reason = v.result.reason === "PATH_NOT_ALLOWED" ? "CLIENT_PATH_NOT_ALLOWED" : v.result.reason;
    const ok = reason === "OK";
    return {
      reason,
      // the verifier's result is otherwise unchanged, its suspect included
      suspectSvc: v.result.suspectSvc,
      suspectInst: v.result.suspectInst,
      rid: v.rid,
      callId: v.callId,
      handOver: ok ? v.result.handOver : null,
      caller: ok ? v.result.suspectSvc : "",
      session,
    };
  }

  /** Handles a tools/call on this session with its rules; see the free function handleToolCall. */
  handleToolCall<R extends Record<string, unknown> & { _meta?: Record<string, unknown> }, D = undefined>(
    params: Record<string, unknown>,
    facts: ToolCallFacts,
    mode: ToolCallMode,
    run: (ctx: { verdict: ReasonCode }) => ToolRun<R, D> | Promise<ToolRun<R, D>>,
  ): Promise<ToolCallOutcome<R, D>> {
    return handleToolCall(this, this.rules, params, facts, mode, run);
  }

  /**
   * Stamps a result for `session`, the session checkCall verified the call against (not necessarily the current
   * one), and carries the attestation's token. The chain runs entry, then tools, then back to `call.caller`,
   * checkCall's caller: the client that made the call. Each stamp commits to its block. The entry's stamp, which hands
   * to the last signer, commits to the route proof the attestation carries; the response stamp sends no proof, so its
   * `proof` is "". A server that acts on
   * influence names it in both (spec influence.md, Content labels): the entry hop's adds nothing, and the tools hop's
   * holds one label of class `cls`, with a fresh content id and `owner` when one is given, and requires `influence` of
   * the client, so a client that would drop the label refuses the response; `cls` is required, and an empty `owner`
   * throws, since a label's owner is never empty. One that does not attests with empty blocks and reads neither. The
   * served classes are handleToolCall's to record, for every result it returns in an attested session.
   */
  attest<R extends Record<string, unknown> & { _meta?: Record<string, unknown> }>(
    session: Session,
    result: R,
    call: { rid: string; callId: string; name: string; args: unknown; caller: string },
    cls?: InfluenceClass,
    owner?: string,
  ): R {
    const [entry, tools] = this.policy.hops;
    const label = resultClass(this.extensions, cls);
    if (label !== undefined && owner === "") {
      throw new Error("a label's owner must not be empty: leave it out when the server's records name none");
    }
    const blocks: [Block, Block] = label === undefined
      ? [EMPTY_BLOCK, EMPTY_BLOCK]
      : [influenceBlock([]), influenceBlock([{ cls: label, cid: newContentId(), ...(owner !== undefined ? { owner } : {}) }], [INFLUENCE])];
    const resultHash = bindResult(result);
    const base = { rid: call.rid, ts: this.now(), inst: this.policy.inst, sess: session.sess };
    const took = bindMcpCall(call.name, call.callId, call.args);
    // the proof's four members: the ones sent in the attestation and the ones the entry's stamp commits to
    const proof = proofMembers(this.policy.routeProof);
    const answered = bindResponse(resultHash, call.callId);
    const s0 = signStamp(
      {
        ...base, svc: entry, rcv: tools, bind: took, ext: commitBlock(blocks[0]),
        proof: commitProof(proof), prev: "",
      },
      this.policy.signingKeys[entry]!,
    );
    const s1 = signStamp(
      { ...base, svc: tools, rcv: call.caller, bind: answered, ext: commitBlock(blocks[1]), proof: "", prev: prevOf(s0.sig) },
      this.policy.signingKeys[tools]!,
    );
    const attestation: ResponseAttestation = { blocks, chain: [s0, s1], proof, resultHash };
    const token = writeToken(attestation as unknown as JsonValue);
    return { ...result, _meta: { ...result._meta, [META_ATTESTATION]: token } };
  }
}
