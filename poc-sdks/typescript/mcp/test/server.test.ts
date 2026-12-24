// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import {
  bindResult,
  buildPolicy,
  canonicalize,
  decideServerCall,
  decode,
  earliestNotAfter,
  EMPTY_BLOCK,
  encode,
  expiryWarnings,
  extensionSettings,
  generateKeyPair,
  INFLUENCE,
  commitBlock,
  commitProof,
  influenceBlock,
  makeBlock,
  NO_EXTENSIONS,
  NoSession,
  prevOf,
  randomBytes,
  readAttestation,
  readSessionReply,
  readToken,
  signReplyCert,
  signKeyring,
  utf8,
  verify,
  verifyRoot,
  verifySessionReply,
  writeToken,
  type InfluenceClass,
  type InfluenceEntry,
  type SessionReply,
} from "@paztport/core";
import {
  checkServerPolicy,
  handleToolCall,
  InvalidParams,
  McpServerSession,
  META_ATTESTATION,
  META_CALL_ID,
  META_EXTENSIONS,
  META_VERDICT,
  readVerdict,
  unusablePinnedClientKeys,
  verifyCall,
  type ServerPolicy,
  type SessionRules,
} from "../src/index.ts";
import {
  CLIENT_EXTENSIONS, CLIENT_NOT_AFTER, CLIENT_POLICY, makeClient, rawSign, sessionParams, type CallToolResult,
} from "./helpers/client.ts";

const RULES: SessionRules = {
  disabledWhenUnsafe: ["create_branch", "create_or_update_file", "push_files", "create_pull_request", "add_issue_comment"],
};

/** A server that acts on influence. */
const ACTS = extensionSettings([INFLUENCE]);

const DAY_MS = 86_400_000;
/** When the server's root and keyring stop being valid: 2100-01-01. */
const NOT_AFTER = 4_102_444_800_000;

/**
 * A consistent server policy for `hops`, with the policy key that signed it so a test can forge
 * parts; `windows` replaces NOT_AFTER as the root's or the keyring's.
 */
function serverSetup(
  hops: readonly [string, string] = ["mcp-entry", "github-tools"],
  windows: { rootNotAfter?: number; keyringNotAfter?: number } = {},
): { cfg: ServerPolicy; policyPrivateKey: string } {
  const [entryName, toolsName] = hops;
  const policy = generateKeyPair();
  const entry = generateKeyPair();
  const tools = generateKeyPair();
  const { signedRoot, bundles } = buildPolicy([[entryName, toolsName]], 8, policy.privateKey, windows.rootNotAfter ?? NOT_AFTER);
  const keyringNotAfter = windows.keyringNotAfter ?? NOT_AFTER;
  const ring = signKeyring({ [entryName]: entry.publicKey, [toolsName]: tools.publicKey }, policy.publicKey, policy.privateKey, keyringNotAfter);
  const cfg: ServerPolicy = {
    policyPublicKey: policy.publicKey,
    signingKeys: { [entryName]: entry.privateKey, [toolsName]: tools.privateKey },
    keyring: ring.services,
    keyringSig: ring.sig,
    keyringNotAfter,
    replyCert: signReplyCert(policy.publicKey, entryName, entry.publicKey, Date.now() + 30 * DAY_MS, policy.privateKey),
    signedRoot,
    routeProof: bundles[entryName]!.proofs[`${entryName}/${toolsName}`]!,
    inst: "mock-github-1",
    hops,
    serverId: "github",
    pinnedClientKeys: [CLIENT_POLICY.publicKey],
    clientOrigins: ["session"],
  };
  return { cfg, policyPrivateKey: policy.privateKey };
}

function serverConfig(): ServerPolicy {
  return serverSetup().cfg;
}

/** Opens a session with the params a client sends for `request`, and reads the reply token the server answers with. */
function handshake(srv: McpServerSession, request: unknown): SessionReply {
  return readSessionReply(srv.openSession(sessionParams(request)).reply);
}

const RESULT: CallToolResult = { content: [{ type: "text", text: "hello" }] };
const CALL = { rid: "rid-1", callId: "call-1", name: "list_issues", args: { owner: "o", repo: "r" }, caller: "pi" };

describe("checkServerPolicy", () => {
  it("aConsistentPolicyPassesAndConstructs", () => {
    const cfg = serverConfig();
    expect(() => checkServerPolicy(cfg, Date.now())).not.toThrow();
    expect(() => checkServerPolicy(cfg, cfg.replyCert.notAfter)).not.toThrow();
    expect(() => new McpServerSession(cfg, RULES, ACTS, Date.now)).not.toThrow();
  });
  it("refusesAMissingOrEmptyClientOrigins", () => {
    const cfg = serverConfig();
    const { clientOrigins: _omitted, ...without } = cfg;
    for (const [what, policy] of [["missing", without as ServerPolicy], ["empty", { ...cfg, clientOrigins: [] }], ["blank", { ...cfg, clientOrigins: [""] }]] as const) {
      expect(() => checkServerPolicy(policy, Date.now()), what).toThrow("clientOrigins must name at least one origin service");
      expect(() => new McpServerSession(policy, RULES, ACTS, Date.now), what).toThrow("clientOrigins must name at least one origin service");
    }
  });
  it("refusesAMissingOrEmptyClientOriginsRegardlessOfShape", () => {
    expect(() => new McpServerSession({ ...serverConfig(), clientOrigins: "session" as unknown as string[] }, RULES, ACTS, Date.now)).toThrow("clientOrigins");
  });
  it("refusesAKeyringItsPolicyKeyDidNotSign", () => {
    const { cfg } = serverSetup();
    const other = generateKeyPair();
    const bad: Record<string, ServerPolicy> = {
      tampered: { ...cfg, keyring: { ...cfg.keyring, "github-tools": generateKeyPair().publicKey } },
      unsigned: { ...cfg, keyringSig: "" },
      "signed by another key": { ...cfg, keyringSig: signKeyring(cfg.keyring, cfg.policyPublicKey, other.privateKey, NOT_AFTER).sig },
      "window moved": { ...cfg, keyringNotAfter: NOT_AFTER + 1 },
      "window not an integer": { ...cfg, keyringNotAfter: 1.5 },
    };
    for (const [name, policy] of Object.entries(bad)) {
      expect(() => checkServerPolicy(policy, Date.now()), name).toThrow("the keyring is not signed by policyPublicKey");
      expect(() => new McpServerSession(policy, RULES, ACTS, Date.now), name).toThrow("the keyring is not signed by policyPublicKey");
    }
  });
  it("refusesAnEntryWithNoKeyringKeyOrAnotherSigningKey", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const { "mcp-entry": _gone, ...services } = cfg.keyring;
    const noEntry = { ...cfg, keyring: services, keyringSig: signKeyring(services, cfg.policyPublicKey, policyPrivateKey, NOT_AFTER).sig };
    expect(() => checkServerPolicy(noEntry, Date.now())).toThrow("the keyring has no key for the entry mcp-entry");
    const inherited = { ...noEntry, keyring: Object.create({ "mcp-entry": cfg.keyring["mcp-entry"] }) };
    Object.assign(inherited.keyring, services);
    expect(() => checkServerPolicy(inherited, Date.now())).toThrow(/keyring/);
    for (const key of [generateKeyPair().privateKey, cfg.signingKeys["github-tools"]!]) {
      const other = { ...cfg, signingKeys: { ...cfg.signingKeys, "mcp-entry": key } };
      expect(() => checkServerPolicy(other, Date.now())).toThrow("signingKeys[mcp-entry] is not the entry's keyring key");
      expect(() => new McpServerSession(other, RULES, ACTS, Date.now)).toThrow("signingKeys[mcp-entry] is not the entry's keyring key");
    }
    const { "mcp-entry": _k, ...noSigningKey } = cfg.signingKeys;
    expect(() => checkServerPolicy({ ...cfg, signingKeys: noSigningKey }, Date.now())).toThrow("signingKeys[mcp-entry] is not the entry's keyring key");
  });
  it("refusesACertificateThatDoesNotCertifyTheEntryKey", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const later = Date.now() + DAY_MS;
    const entryKey = cfg.keyring["mcp-entry"]!;
    const another = generateKeyPair();
    const forged: Record<string, [ServerPolicy["replyCert"], string]> = {
      "for another service": [signReplyCert(cfg.policyPublicKey, "github-tools", entryKey, later, policyPrivateKey), "replyCert is for github-tools, not the entry mcp-entry"],
      "for another key": [signReplyCert(cfg.policyPublicKey, "mcp-entry", cfg.keyring["github-tools"]!, later, policyPrivateKey), "replyCert names a key other than the entry's keyring key"],
      "signed by another policy key": [signReplyCert(cfg.policyPublicKey, "mcp-entry", entryKey, later, another.privateKey), "replyCert is not signed by policyPublicKey"],
      "naming another policy key": [signReplyCert(another.publicKey, "mcp-entry", entryKey, later, another.privateKey), "replyCert is not signed by policyPublicKey"],
      expired: [signReplyCert(cfg.policyPublicKey, "mcp-entry", entryKey, Date.now() - 1, policyPrivateKey), "replyCert expired at"],
    };
    for (const [name, [replyCert, why]] of Object.entries(forged)) {
      expect(() => checkServerPolicy({ ...cfg, replyCert }, Date.now()), name).toThrow(why);
      expect(() => new McpServerSession({ ...cfg, replyCert }, RULES, ACTS, Date.now), name).toThrow(why);
    }
  });
  it("refusesAKeyringWithoutAWindowAsItRefusesOneThatIsNotAnInteger", () => {
    // signed over its services and policy key alone, so only the missing window refuses it
    const { cfg, policyPrivateKey } = serverSetup();
    const { keyringNotAfter: _w, ...rest } = cfg;
    const keyringSig = encode(rawSign(policyPrivateKey, utf8("paztport-keyring\ned25519\n" + canonicalize({ policy: cfg.policyPublicKey, services: cfg.keyring }))));
    const noWindow = { ...rest, keyringSig } as ServerPolicy;
    expect(() => checkServerPolicy(noWindow, Date.now())).toThrow("the keyring is not signed by policyPublicKey");
    expect(() => new McpServerSession(noWindow, RULES, ACTS, Date.now)).toThrow("the keyring is not signed by policyPublicKey");
  });
  it("expiredKeyring", () => {
    const { cfg } = serverSetup(undefined, { keyringNotAfter: 5_000 });
    expect(() => checkServerPolicy(cfg, 5_000)).not.toThrow();
    expect(() => checkServerPolicy(cfg, 5_001)).toThrow("the keyring expired at 5000 (1970-01-01T00:00:05.000Z)");
  });
  it("anExpiredRootIsRefused", () => {
    const { cfg } = serverSetup(undefined, { rootNotAfter: 5_000 });
    expect(() => checkServerPolicy(cfg, 5_001)).toThrow("the root expired at 5000");
  });
  it("refusesARootWithoutAWindowAsItRefusesOneThatIsNotAnInteger", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const { notAfter: _n, ...root } = cfg.signedRoot;
    // signed over its root and rootId alone, in version 5's bytes, so only the missing window refuses it
    const unwindowed = "paztport-root\ned25519\n" + canonicalize({ root: root.root, rootId: root.rootId });
    const noWindow = { ...root, sig: encode(rawSign(policyPrivateKey, utf8(unwindowed))) } as typeof cfg.signedRoot;
    for (const signedRoot of [noWindow, { ...cfg.signedRoot, notAfter: 1.5 }]) {
      expect(() => checkServerPolicy({ ...cfg, signedRoot }, Date.now())).toThrow("the root is not signed by policyPublicKey");
    }
  });
  it("rootNotSignedByPolicyKey", () => {
    const { cfg } = serverSetup();
    const other = serverSetup().cfg.signedRoot;
    for (const signedRoot of [other, { ...cfg.signedRoot, sig: other.sig }, { ...cfg.signedRoot, notAfter: NOT_AFTER + 1 }]) {
      expect(() => checkServerPolicy({ ...cfg, signedRoot }, Date.now())).toThrow("the root is not signed by policyPublicKey");
    }
  });
  it("routeProofDoesNotProve", () => {
    const { cfg } = serverSetup();
    const elsewhere = serverSetup(["mcp-entry", "other-tools"]).cfg.routeProof;
    expect(() => checkServerPolicy({ ...cfg, routeProof: elsewhere }, Date.now())).toThrow("the route proof for mcp-entry/github-tools does not prove against the root");
  });
  // wire.md, Suites: "A process's own private key in a suite it does not implement, or with bytes that are not a
  // private key of its suite, is an error at startup." It is told apart from a key that is not the keyring's, names
  // the setting, and never quotes the key.
  it("aSigningKeyTheServerCannotUseIsRefusedAtStartUpSayingWhy", () => {
    const { cfg } = serverSetup();
    for (const svc of ["mcp-entry", "github-tools"]) {
      const own = cfg.signingKeys[svc]!;
      const bytes = own.slice("ed25519.".length);
      const cases: [string, string][] = [
        [bytes, "the private key is not a key text: it names no signature suite"],
        ["not-a-key", "the private key is not a key text: it names no signature suite"],
        [`mldsa44.${bytes}`, "the private key is in a signature suite this SDK does not implement"],
        ["ed25519.AAAA", "the private key is not an ed25519 private key"],
        [cfg.keyring[svc]!, "the private key is not an ed25519 private key"],
      ];
      for (const [key, why] of cases) {
        const bad = { ...cfg, signingKeys: { ...cfg.signingKeys, [svc]: key } };
        let message = "";
        try {
          checkServerPolicy(bad, Date.now());
        } catch (e) {
          message = (e as Error).message;
        }
        expect(message, key).toBe(`server policy refused: signingKeys[${svc}] cannot be used: ${why}`);
        for (const needle of ["MC4CAQAw", "MCow", bytes]) expect(message.includes(needle), key).toBe(false);
        expect(() => new McpServerSession(bad, RULES, ACTS, Date.now), key).toThrow(`signingKeys[${svc}] cannot be used`);
      }
    }
  });
  // A keyring no reader takes is refused at start-up, though the policy key signed it: every reply would carry it,
  // and every client's check would be MALFORMED_REPLY.
  it("anOwnKeyringHoldingAMalformedKeyTextIsRefusedAtStartUp", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const bare = cfg.keyring["github-tools"]!.slice("ed25519.".length);
    const services = { ...cfg.keyring, legacy: bare };
    const body = canonicalize({ notAfter: cfg.keyringNotAfter, policy: cfg.policyPublicKey, services });
    const keyringSig = encode(rawSign(policyPrivateKey, utf8("paztport-keyring\ned25519\n" + body)));
    const bad = { ...cfg, keyring: services, keyringSig };
    expect(() => checkServerPolicy(bad, Date.now())).toThrow("server policy refused: the keyring holds a key that is not a key text");
    expect(() => new McpServerSession(bad, RULES, ACTS, Date.now)).toThrow("the keyring holds a key that is not a key text");
    // the same keyring with the key in a suite the server does not implement is one every reader takes
    const next = { ...cfg.keyring, next: `mldsa44.${bare}` };
    const nextBody = canonicalize({ notAfter: cfg.keyringNotAfter, policy: cfg.policyPublicKey, services: next });
    const good = { ...cfg, keyring: next, keyringSig: encode(rawSign(policyPrivateKey, utf8("paztport-keyring\ned25519\n" + nextBody))) };
    expect(() => checkServerPolicy(good, Date.now())).not.toThrow();
  });
  // sessions.md, Status: a session is attested only under a pinned client policy key, so a pin that could never be
  // one is a mistake in the server's own settings. It is named by its place and never quoted.
  it("aPinnedClientKeyThatCouldNeverAttestIsRefusedAtStartUpNamingItsPlace", () => {
    const { cfg } = serverSetup();
    const own = generateKeyPair();
    const bytes = CLIENT_POLICY.publicKey.slice("ed25519.".length);
    const cases: [string, string][] = [
      [bytes, "is not a key text (<suite>.<base64url>): a key that names no signature suite was written for an earlier wire version"],
      ["plain words", "is not a key text (<suite>.<base64url>): a key that names no signature suite was written for an earlier wire version"],
      ["ed25519.AAAA", "is in the suite ed25519 and its bytes are not a public key of it"],
      [own.privateKey, "is in the suite ed25519 and its bytes are not a public key of it"],
    ];
    for (const [pin, why] of cases) {
      const bad = { ...cfg, pinnedClientKeys: [CLIENT_POLICY.publicKey, pin] };
      let message = "";
      try {
        checkServerPolicy(bad, Date.now());
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message, pin).toBe(`server policy refused: pinnedClientKeys[1] ${why}`);
      for (const needle of [bytes, own.privateKey.slice("ed25519.".length), "AAAA", "plain words"]) {
        expect(message.includes(needle), pin).toBe(false);
      }
      const warned: string[] = [];
      expect(() => new McpServerSession(bad, RULES, ACTS, Date.now, (m) => warned.push(m)), pin).toThrow("pinnedClientKeys[1]");
      expect(warned, pin).toEqual([]);
    }
    expect(() => checkServerPolicy({ ...cfg, pinnedClientKeys: [7 as unknown as string] }, Date.now())).toThrow(
      "server policy refused: pinnedClientKeys[0] is not a key text",
    );
    for (const noList of [undefined, CLIENT_POLICY.publicKey, { 0: CLIENT_POLICY.publicKey }]) {
      expect(() => checkServerPolicy({ ...cfg, pinnedClientKeys: noList as unknown as string[] }, Date.now())).toThrow(
        "server policy refused: pinnedClientKeys must be a list of client policy keys",
      );
    }
  });
  // wire.md, Suites: a key in a suite the SDK does not implement verifies nothing. A partner may pin a client's
  // newer key while a suite is rolled out, so the pin is kept, and the operator is told once why its sessions
  // open unsafe.
  it("aPinnedClientKeyInASuiteTheSdkDoesNotImplementIsKeptAndWarnedOfOnce", () => {
    const { cfg } = serverSetup();
    const bytes = CLIENT_POLICY.publicKey.slice("ed25519.".length);
    const other = `mldsa44.${bytes}`;
    const pinned = { ...cfg, pinnedClientKeys: [other, CLIENT_POLICY.publicKey, "x25.AAAA"] };
    expect(() => checkServerPolicy(pinned, Date.now())).not.toThrow();
    expect(unusablePinnedClientKeys(pinned.pinnedClientKeys)).toEqual([0, 2]);
    expect(unusablePinnedClientKeys(cfg.pinnedClientKeys)).toEqual([]);
    const warned: string[] = [];
    const srv = new McpServerSession(pinned, RULES, ACTS, Date.now, (m) => warned.push(m));
    expect(warned).toEqual([
      "paztport: pinnedClientKeys[0] is in the signature suite mldsa44, which this SDK does not implement: nothing verifies under it, so every session under it opens unsafe",
      "paztport: pinnedClientKeys[2] is in the signature suite x25, which this SDK does not implement: nothing verifies under it, so every session under it opens unsafe",
    ]);
    expect(warned.join().includes(bytes)).toBe(false);
    // the pin beside it still attests, and no handshake warns again
    expect(handshake(srv, makeClient().request()).status).toBe("attested");
    expect(handshake(srv, makeClient().request()).status).toBe("attested");
    expect(warned).toHaveLength(2);
    // a server with no such pin warns of nothing
    const quiet: string[] = [];
    new McpServerSession(cfg, RULES, ACTS, Date.now, (m) => quiet.push(m));
    expect(quiet).toEqual([]);
  });
  it("toolsKeyMismatch", () => {
    const { cfg } = serverSetup();
    for (const key of [generateKeyPair().privateKey, cfg.signingKeys["mcp-entry"]!]) {
      const bad = { ...cfg, signingKeys: { ...cfg.signingKeys, "github-tools": key } };
      expect(() => checkServerPolicy(bad, Date.now())).toThrow("signingKeys[github-tools] is not the tools hop's keyring key");
    }
    const { "github-tools": _t, ...noKey } = cfg.signingKeys;
    expect(() => checkServerPolicy({ ...cfg, signingKeys: noKey }, Date.now())).toThrow("signingKeys[github-tools]");
  });
  it("aKeyringSignedWithoutTheToolsHopIsRefused", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const { "github-tools": _gone, ...services } = cfg.keyring;
    const ring = signKeyring(services, cfg.policyPublicKey, policyPrivateKey, NOT_AFTER);
    expect(() => checkServerPolicy({ ...cfg, keyring: ring.services, keyringSig: ring.sig }, Date.now())).toThrow("the keyring has no key for the tools hop github-tools");
  });
  it("aToolsHopNamedOnlyByInheritanceHasNoKey", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const { "github-tools": inheritedKey, ...services } = cfg.keyring;
    const ring = signKeyring(services, cfg.policyPublicKey, policyPrivateKey, NOT_AFTER);
    // canonicalize refuses a prototype-bearing keyring, so the signature check fails before the own-member check can run
    const keyring = Object.assign(Object.create({ "github-tools": inheritedKey }), services) as Record<string, string>;
    expect(() => checkServerPolicy({ ...cfg, keyring, keyringSig: ring.sig }, Date.now())).toThrow("the keyring is not signed by policyPublicKey");
  });
  it("aNotAfterBeyondDateRangeNeverMakesAMessageThrow", () => {
    const big = Number.MAX_SAFE_INTEGER;
    const { cfg } = serverSetup(undefined, { keyringNotAfter: big });
    expect(() => checkServerPolicy(cfg, Date.now())).not.toThrow();
    expect(() => checkServerPolicy(cfg, big + 1)).toThrow(`the keyring expired at ${big}`);
    const { cfg: c2 } = serverSetup(undefined, { rootNotAfter: 1 });
    expect(() => checkServerPolicy(c2, 2)).toThrow("the root expired at 1 (1970-01-01T00:00:00.001Z)");
    const warned: string[] = [];
    new McpServerSession(cfg, RULES, ACTS, Date.now, (m) => warned.push(m));
    expect(warned.every((m) => !m.includes("keyring"))).toBe(true);
  });
  it("warnsNearExpiry", () => {
    const now = Date.now();
    const near = now + 41 * 3_600_000;
    const { cfg, policyPrivateKey } = serverSetup(undefined, { keyringNotAfter: near, rootNotAfter: near });
    const warned: string[] = [];
    // the default certificate is long-lived, so only the keyring and root warn
    new McpServerSession(cfg, RULES, ACTS, () => now, (m) => warned.push(m));
    expect(warned).toHaveLength(2);
    expect(warned[0]).toContain("keyring");
    expect(warned[0]).toContain(`notAfter ${near} (${new Date(near).toISOString()})`);
    expect(warned[1]).toContain("root");
    const certNear = { ...cfg, replyCert: signReplyCert(cfg.policyPublicKey, "mcp-entry", cfg.keyring["mcp-entry"]!, near, policyPrivateKey) };
    expect(expiryWarnings(certNear, now).map((m) => m.includes("replyCert"))).toContain(true);
    const { cfg: farCfg, policyPrivateKey: farKey } = serverSetup();
    const far = { ...farCfg, replyCert: signReplyCert(farCfg.policyPublicKey, "mcp-entry", farCfg.keyring["mcp-entry"]!, now + 30 * DAY_MS, farKey) };
    const quiet: string[] = [];
    new McpServerSession(far, RULES, ACTS, () => now, (m) => quiet.push(m));
    expect(quiet).toEqual([]);
  });
  it("judgesExpiryAtTheSessionsClock", () => {
    const cfg = serverConfig();
    const { notAfter } = cfg.replyCert;
    expect(() => new McpServerSession(cfg, RULES, ACTS, () => notAfter, () => {})).not.toThrow();
    expect(() => new McpServerSession(cfg, RULES, ACTS, () => notAfter + 1)).toThrow("replyCert expired at");
  });
});

describe("session handshake", () => {
  it("aRequestObjectAsParamsIsInvalidParams", () => {
    // the request itself, not its token, as a peer that sends values would
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const request = makeClient().request();
    expect(() => srv.openSession(request)).toThrow(InvalidParams);
    expect(() => srv.openSession({ request })).toThrow(new InvalidParams("member request is not a string"));
    expect(srv.session()).toBeUndefined();
  });
  it("aRequestWithMetaOpensItsSession", () => {
    // MCP allows _meta, such as a progress token, on every request; it is not the request's
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const { reply } = srv.openSession({ ...sessionParams(makeClient().request()), _meta: { progressToken: 1 } });
    expect(readSessionReply(reply).status).toBe("attested");
    expect(srv.session()?.status).toBe("attested");
  });
  it("aRequestWithAnotherMemberIsInvalidParams", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const params = { ...sessionParams(makeClient().request()), other: 1 };
    expect(() => srv.openSession(params)).toThrow(InvalidParams);
    expect(srv.session()).toBeUndefined();
  });
  it("attestedWhenBothRoots", () => {
    const cfg = serverConfig();
    const srv = new McpServerSession(cfg, RULES, ACTS, Date.now);
    const reply = handshake(srv, makeClient({ withRoot: true }).request());
    expect(reply.status).toBe("attested");
    expect(reply.disabled).toEqual([]);
    expect(reply.serverRoot).toEqual(cfg.signedRoot);
    expect(reply.serverRoot!.notAfter).toBe(NOT_AFTER);
    expect(verifyRoot(reply.serverRoot!, cfg.policyPublicKey)).toBe(true);
    expect(srv.session()?.sess).toBe(reply.sess);
    expect(srv.session()?.status).toBe("attested");
  });
  it("aClientRootAndKeyringWindowSurviveParsing", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const req = makeClient().request();
    expect(req.clientRoot!.notAfter).toBe(CLIENT_NOT_AFTER);
    expect(req.clientKeyringNotAfter).toBe(CLIENT_NOT_AFTER);
    expect(handshake(srv, JSON.parse(JSON.stringify(req))).status).toBe("attested");
    expect(srv.session()!.request.clientRoot).toEqual(req.clientRoot);
    expect(srv.session()!.request.clientKeyringNotAfter).toBe(CLIENT_NOT_AFTER);
  });
  it("aTamperedClientKeyringNotAfterIsUnsafe", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const req = makeClient().request();
    expect(handshake(srv, { ...req, clientKeyringNotAfter: CLIENT_NOT_AFTER + 1 }).status).toBe("unsafe");
    expect(handshake(srv, { ...req, clientRoot: { ...req.clientRoot!, notAfter: CLIENT_NOT_AFTER + 1 } }).status).toBe("unsafe");
  });
  it("aMalformedNotAfterOpensNoSession", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const good = makeClient().request();
    expect(handshake(srv, good).status).toBe("attested");
    const current = srv.session();
    for (const bad of [1.5, -1, 2 ** 53, "x", null, true, {}, []]) {
      expect(() => handshake(srv, { ...good, clientKeyringNotAfter: bad }), `keyring ${String(bad)}`).toThrow(InvalidParams);
      const root = { ...good.clientRoot!, notAfter: bad };
      expect(() => handshake(srv, { ...good, clientRoot: root }), `root ${String(bad)}`).toThrow(InvalidParams);
    }
    // a token holding a number that is not a protocol integer is refused without repeating it
    for (const bad of [1.5, -1, 2 ** 53]) {
      const refused = () => handshake(srv, { ...good, clientKeyringNotAfter: bad });
      expect(refused, String(bad)).toThrow(/^json parse: /);
      expect(refused, String(bad)).not.toThrow(String(bad));
    }
    const ring = { ...good, clientKeyringNotAfter: "x" };
    expect(() => handshake(srv, ring)).toThrow("member clientKeyringNotAfter is not an integer");
    const root = { ...good, clientRoot: { ...good.clientRoot!, notAfter: "x" } };
    expect(() => handshake(srv, root)).toThrow("member notAfter is not an integer");
    // a request that opens no session leaves the current one in place
    expect(srv.session()).toBe(current);
  });
  it("clientMaterialWithoutNotAfterOpensNoSession", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const good = makeClient().request();
    expect(handshake(srv, good).status).toBe("attested");
    const current = srv.session();
    const { clientKeyringNotAfter: _w, ...noRingWindow } = good;
    const { notAfter: _n, ...root } = good.clientRoot!;
    expect(() => handshake(srv, noRingWindow)).toThrow(InvalidParams);
    expect(() => handshake(srv, noRingWindow)).toThrow("no member clientKeyringNotAfter");
    expect(() => handshake(srv, { ...good, clientRoot: root })).toThrow(InvalidParams);
    expect(() => handshake(srv, { ...good, clientRoot: root })).toThrow("no member notAfter");
    expect(srv.session()).toBe(current);
  });
  it("aRequestValueWithAnExtraMemberIsInvalidParams", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const good = makeClient().request();
    const extraInRoot = { ...good, clientRoot: { ...good.clientRoot!, note: "added" } };
    for (const request of [{ ...good, serverEntry: "mcp-entry" }, extraInRoot]) {
      expect(() => handshake(srv, request)).toThrow(InvalidParams);
      expect(() => handshake(srv, request)).toThrow("a member the object does not define");
    }
    expect(srv.session()).toBeUndefined();
  });
  it("anExpiredClientRootOrKeyringIsUnsafeAtTheHandshake", () => {
    const T = Date.now() + 60_000;
    for (const [what, opts] of [["keyring", { keyringNotAfter: T }], ["root", { rootNotAfter: T }]] as const) {
      let now = Date.now();
      const srv = new McpServerSession(serverConfig(), RULES, ACTS, () => now);
      now = T;
      expect(handshake(srv, makeClient(opts).request()).status, `${what} at notAfter`).toBe("attested");
      now = T + 1;
      expect(handshake(srv, makeClient(opts).request()).status, `${what} one ms past`).toBe("unsafe");
    }
  });
  it("aServerWhoseOwnRootOrKeyringExpiredDegradesToUnsafeSessions", () => {
    const T = Date.now() + 60_000;
    for (const [what, windows] of [["keyring", { keyringNotAfter: T }], ["root", { rootNotAfter: T }]] as const) {
      let now = Date.now();
      const { cfg } = serverSetup(["mcp-entry", "github-tools"], windows);
      const srv = new McpServerSession(cfg, RULES, ACTS, () => now, () => {});
      const client = makeClient();
      const first = handshake(srv, client.request());
      expect(first.status, what).toBe("attested");
      expect(client.acceptReply(first, cfg.policyPublicKey), what).toBe(true);
      // a session opened before expiry is still verified against the client's material
      now = T + 1;
      expect(srv.checkCall(client.callParams("list_issues", { owner: "o" }, [], { now })).reason, `${what} earlier session`).toBe("OK");
      // every new session is unsafe: reads run, writes are refused, as for any unattested caller
      const req = client.request();
      const reply = handshake(srv, req);
      expect(reply.status, what).toBe("unsafe");
      expect(reply.disabled, what).toEqual(RULES.disabledWhenUnsafe);
      const decide = (tool: string) =>
        decideServerCall({
          tool, attested: srv.session()?.status === "attested", disabledWhenUnsafe: RULES.disabledWhenUnsafe,
        });
      expect(decide("list_issues"), what).toBe("OK");
      expect(decide("create_pull_request"), what).toBe("UNSAFE_SESSION");
      // and a client judging the reply at that time refuses it, so it takes its replacement path
      expect(verifySessionReply(reply, req, cfg.policyPublicKey, "mcp-entry", now), what).toBe(false);
    }
  });
  it("callsArePolicyExpiredOnceTheClientsRootOrKeyringWindowHasPassed", () => {
    const T = 1_900_000_000_000;
    for (const [what, opts] of [["keyring", { keyringNotAfter: T }], ["root", { rootNotAfter: T }]] as const) {
      let now = Date.now();
      const cfg = serverConfig();
      const srv = new McpServerSession(cfg, RULES, ACTS, () => now, () => {});
      const client = makeClient(opts);
      const reply = handshake(srv, client.request());
      expect(reply.status, what).toBe("attested");
      expect(client.acceptReply(reply, cfg.policyPublicKey), what).toBe(true);
      now = T;
      expect(srv.checkCall(client.callParams("list_issues", { owner: "o" }, [], { now: T })).reason, `${what} at notAfter`).toBe("OK");
      now = T + 1;
      const r = srv.checkCall(client.callParams("list_issues", { owner: "o" }, [], { now: T + 1 }));
      expect({ reason: r.reason, caller: r.caller, handOver: r.handOver }, `${what} one ms past`).toEqual({ reason: "POLICY_EXPIRED", caller: "", handOver: null });
    }
  });
  it("unsafeWithoutClientRootDisablesWrites", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const reply = handshake(srv, makeClient({ withRoot: false }).request());
    expect(reply.status).toBe("unsafe");
    expect(reply.disabled).toEqual(RULES.disabledWhenUnsafe);
    expect(srv.session()?.status).toBe("unsafe");
  });
  it("aPinnedClientWithASignedKeyringIsAttested", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    expect(handshake(srv, makeClient().request()).status).toBe("attested");
  });
  it("anUnpinnedClientKeyIsUnsafe", () => {
    const srv = new McpServerSession({ ...serverConfig(), pinnedClientKeys: [generateKeyPair().publicKey] }, RULES, ACTS, Date.now);
    const reply = handshake(srv, makeClient().request());
    expect(reply.status).toBe("unsafe");
    expect(reply.disabled).toEqual(RULES.disabledWhenUnsafe);
    const none = new McpServerSession({ ...serverConfig(), pinnedClientKeys: [] }, RULES, ACTS, Date.now);
    expect(handshake(none, makeClient().request()).status).toBe("unsafe");
  });
  it("aRequestWithNoKeyringSignatureIsInvalidParams", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const { clientKeyringSig: _sig, ...missing } = makeClient().request();
    for (const request of [missing, { ...missing, clientKeyringSig: null }, { ...missing, clientKeyringSig: "" }, { ...missing, clientKeyringSig: 7 }]) {
      expect(() => handshake(srv, request)).toThrow(InvalidParams);
    }
    expect(srv.session()).toBeUndefined();
  });
  it("replyVerifiesForClient", () => {
    const cfg = serverConfig();
    const srv = new McpServerSession(cfg, RULES, ACTS, Date.now);
    const client = makeClient();
    const reply = handshake(srv, client.request());
    expect(client.acceptReply(reply, cfg.policyPublicKey)).toBe(true);
    expect(client.acceptReply(reply, generateKeyPair().publicKey)).toBe(false);
  });
  it("replyCarriesKeyringSigAndEntrySignature", () => {
    const cfg = serverConfig();
    const srv = new McpServerSession(cfg, RULES, ACTS, Date.now);
    const client = makeClient();
    const req = client.request();
    const reply = handshake(srv, req);
    expect(reply.serverKeyring).toEqual(cfg.keyring);
    expect(reply.serverKeyringSig).toBe(cfg.keyringSig);
    expect(reply.serverKeyringNotAfter).toBe(NOT_AFTER);
    expect(reply.serverReplyCert).toEqual(cfg.replyCert);
    const { sig, ...body } = reply;
    // the entry key's signature over the reply's signed bytes: the prefix, the key's suite, then the body's JCS
    const bytes = utf8("paztport-session-reply\ned25519\n" + canonicalize(body));
    expect(sig).toBe(encode(rawSign(cfg.signingKeys["mcp-entry"]!, bytes)));
    expect(verify(cfg.keyring["mcp-entry"]!, "paztport-session-reply\n", utf8(canonicalize(body)), decode(sig))).toBe(true);
    expect(verify(cfg.policyPublicKey, "paztport-session-reply\n", utf8(canonicalize(body)), decode(sig))).toBe(false);
    expect(verifySessionReply(reply, req, cfg.policyPublicKey, "mcp-entry", Date.now())).toBe(true);
    // stripped of its certificate and keyring signature, the reply is in the policy-key form, which it fails
    const { serverKeyringSig: _ks, serverReplyCert: _rc, ...stripped } = reply;
    expect(verifySessionReply(stripped as SessionReply, req, cfg.policyPublicKey, "mcp-entry", Date.now())).toBe(false);
    expect(client.acceptReply(reply, cfg.policyPublicKey)).toBe(true);
  });
  it("disabledInReplyIsACopy", () => {
    const rules: SessionRules = { disabledWhenUnsafe: ["create_branch"] };
    const srv = new McpServerSession(serverConfig(), rules, ACTS, Date.now);
    const reply = handshake(srv, makeClient({ withRoot: false }).request());
    reply.disabled.push("list_issues");
    expect(rules.disabledWhenUnsafe).toEqual(["create_branch"]);
    expect(handshake(srv, makeClient({ withRoot: false }).request()).disabled).toEqual(["create_branch"]);
  });
  it("protoKeyInClientKeyringIsOrdinary", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const req = JSON.parse(JSON.stringify(makeClient().request()).replace('"clientKeyring":{', '"clientKeyring":{"__proto__":"mldsa44.AAAA",'));
    handshake(srv, req);
    const ring = srv.session()!.request.clientKeyring;
    expect(Object.hasOwn(ring, "__proto__")).toBe(true);
    expect(ring["__proto__"]).toBe("mldsa44.AAAA");
    expect(Object.keys(ring)).toContain("session");
  });
  it("malformedSessionRequestThrows", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    for (const bad of [null, "x", {}]) {
      expect(() => handshake(srv, bad)).toThrow();
    }
    // each is a whole request but for the one member it alters, so it is refused for that member
    const good = JSON.parse(JSON.stringify(makeClient().request())) as Record<string, unknown>;
    const altered: [Record<string, unknown>, string][] = [
      [{ ...good, clientPolicyKey: 1 }, "member clientPolicyKey is not a string"],
      [{ ...good, clientKeyring: [] }, "member clientKeyring is not an object"],
      [{ ...good, clientRoot: { rootId: "v" } }, "no member notAfter"],
    ];
    for (const [bad, why] of altered) {
      expect(() => srv.openSession({ request: writeToken(bad as never) }), why).toThrow(new InvalidParams(why));
    }
    expect(srv.session()).toBeUndefined();
  });
  // sessions.md, The request: a request whose clientPolicyKey, or a value of whose clientKeyring, is a malformed key
  // text is answered Invalid params and opens no session; a key in a suite the server does not implement reads
  it("aRequestHoldingAMalformedKeyTextIsInvalidParamsAndNeverQuotesIt", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const good = makeClient().request();
    expect(handshake(srv, good).status).toBe("attested");
    const current = srv.session();
    const bare = good.clientPolicyKey.slice("ed25519.".length);
    const sessionBare = good.clientKeyring.session!.slice("ed25519.".length);
    for (const key of [bare, "k", "", "ed25519.", "Ed25519.AAAA"]) {
      expect(() => handshake(srv, { ...good, clientPolicyKey: key }), key).toThrow(InvalidParams);
      expect(() => handshake(srv, { ...good, clientKeyring: { ...good.clientKeyring, orders: key } }), key).toThrow(InvalidParams);
    }
    const messages = [{ ...good, clientPolicyKey: bare }, { ...good, clientKeyring: { ...good.clientKeyring, session: sessionBare } }].map((request) => {
      try {
        handshake(srv, request);
      } catch (e) {
        return (e as Error).message;
      }
      throw new Error("opened a session");
    });
    expect(messages[0]).toContain("clientPolicyKey");
    expect(messages[1]).toContain("clientKeyring");
    for (const message of messages) {
      for (const needle of ["MCow", bare, sessionBare, good.clientPolicyKey, good.clientKeyring.session!]) {
        expect(message).not.toContain(needle);
      }
    }
    // a request that does not read leaves the current session in place
    expect(srv.session()).toBe(current);
  });
  it("aRequestHoldingAKeyTheServerCannotUseReadsAndTheKeyVerifiesNothing", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const good = makeClient().request();
    // the keyring's signature no longer covers the keyring, so the session is unsafe: the request itself reads
    const reply = handshake(srv, { ...good, clientKeyring: { ...good.clientKeyring, orders: "mldsa44.AAAA" } });
    expect(reply.status).toBe("unsafe");
    expect(srv.session()!.request.clientKeyring.orders).toBe("mldsa44.AAAA");
    // a client policy key the server cannot use is not the pinned key, and verifies nothing
    expect(handshake(srv, { ...good, clientPolicyKey: `mldsa44.${good.clientPolicyKey.slice("ed25519.".length)}` }).status).toBe("unsafe");
  });
  // sessions.md, The session id, A root signature of the wrong length: such a root is one whose signature does not
  // verify, and the session is unsafe
  it("aClientRootSignatureOfTheWrongLengthOpensAnUnsafeSession", () => {
    const cfg = serverConfig();
    const srv = new McpServerSession(cfg, RULES, ACTS, Date.now);
    const client = makeClient();
    const good = client.request();
    for (const sig of [encode(decode(good.clientRoot!.sig).subarray(0, 63)), encode(randomBytes(65)), encode(randomBytes(1))]) {
      const request = { ...good, clientRoot: { ...good.clientRoot!, sig } };
      const reply = handshake(srv, request);
      expect(reply.status, sig).toBe("unsafe");
      expect(reply.disabled, sig).toEqual(RULES.disabledWhenUnsafe);
      expect(srv.session()).toMatchObject({ sess: reply.sess, status: "unsafe" });
      // the reply is one the client's own check accepts for the request it sent
      expect(verifySessionReply(reply, request, cfg.policyPublicKey, "mcp-entry", Date.now()), sig).toBe(true);
    }
  });
  // sessions.md, The request: "It MUST also open none when the nonce is not 16 bytes or the client root's sig is not
  // canonical base64url … A request that opens no session leaves the connection's current session, if any, in place"
  it("aRequestThatOpensNoSessionThrowsAndLeavesTheCurrentSessionInPlace", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const good = makeClient().request();
    expect(handshake(srv, good).status).toBe("attested");
    const current = srv.session();
    const none = [
      { ...good, nonce: encode(randomBytes(15)) },
      { ...good, nonce: encode(randomBytes(17)) },
      { ...good, clientRoot: null, nonce: encode(randomBytes(15)) },
      { ...good, clientRoot: { ...good.clientRoot!, sig: `${good.clientRoot!.sig}=` } },
      { ...good, clientRoot: { ...good.clientRoot!, sig: "!!" } },
    ];
    for (const request of none) {
      expect(() => handshake(srv, request), JSON.stringify([request.nonce, request.clientRoot?.sig])).toThrow("the request opens no session");
      // its own class, so a host tells it from invalid params (-32602) and from a fault of its own
      let thrown: unknown;
      try {
        handshake(srv, request);
      } catch (e) {
        thrown = e;
      }
      expect(thrown).toBeInstanceOf(NoSession);
      expect(thrown).not.toBeInstanceOf(InvalidParams);
      expect(srv.session()).toBe(current);
    }
    const fresh = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    expect(() => handshake(fresh, none[0])).toThrow("the request opens no session");
    expect(fresh.session()).toBeUndefined();
  });
});

describe("response attestation", () => {
  function setup() {
    const cfg = serverConfig();
    const srv = new McpServerSession(cfg, RULES, ACTS, Date.now);
    const client = makeClient();
    const reply = handshake(srv, client.request());
    expect(client.acceptReply(reply, cfg.policyPublicKey)).toBe(true);
    return { cfg, srv, client, reply };
  }
  it("attestedResponseVerifiesForClient", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "third-party");
    const v = client.verify(out, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!);
    expect(v.reason).toBe("OK");
    expect(v.entries).toEqual([{ cls: "third-party", src: "server:github", h: bindResult(RESULT), cid: expect.any(String) }]);
    expect(RESULT._meta).toBeUndefined();
  });
  it("aResponsesTwoBlocksNameInfluenceAndTheLastHoldsTheLabelAndRequiresIt", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "private");
    const att = readAttestation((out._meta as Record<string, string>)[META_ATTESTATION]!);
    const plain = att.blocks.map((b) => ({ items: { ...b.items }, requires: b.requires }));
    expect(plain).toEqual([
      { items: { [INFLUENCE]: [] }, requires: [] },
      { items: { [INFLUENCE]: [{ cls: "private", cid: expect.any(String) }] }, requires: [INFLUENCE] },
    ]);
    expect(att.chain.map((s) => s.ext)).toEqual(att.blocks.map((b) => commitBlock(b)));
    const v = client.verify(out, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!, Date.now(), CLIENT_EXTENSIONS);
    expect(v.reason).toBe("OK");
  });
  it("attestationLabelMatchesClass", () => {
    const { srv } = setup();
    for (const cls of ["third-party", "private", "public", "local-untrusted"] as const) {
      const att = readAttestation((srv.attest(srv.session()!, RESULT, CALL, cls)._meta as Record<string, string>)[META_ATTESTATION]!);
      const labels = att.blocks[1]!.items[INFLUENCE] as { cls: string; cid: string }[];
      expect(labels).toHaveLength(1);
      expect(labels[0]!.cls).toBe(cls);
      expect(typeof labels[0]!.cid).toBe("string");
      expect(att.chain.map((s) => s.svc)).toEqual(["mcp-entry", "github-tools"]);
    }
  });
  it("aServerThatActsOnInfluenceRequiresAClassToAttest", () => {
    const { srv } = setup();
    expect(() => srv.attest(srv.session()!, RESULT, CALL)).toThrow("a server that acts on influence needs the class of every result");
  });
  it("aLabelCarriesTheOwnerTheServerGivesAndTheClientsEntryKeepsIt", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "private", "payments");
    const att = readAttestation((out._meta as Record<string, string>)[META_ATTESTATION]!);
    expect(att.blocks[1]!.items[INFLUENCE]).toEqual([{ cls: "private", cid: expect.any(String), owner: "payments" }]);
    const v = client.verify(out, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!);
    expect(v.reason).toBe("OK");
    expect(v.entries).toEqual([{ cls: "private", src: "server:github", h: bindResult(RESULT), cid: expect.any(String), owner: "payments" }]);
  });
  it("anEmptyOwnerIsRefusedNotSentAsNoOwner", () => {
    const { srv } = setup();
    expect(() => srv.attest(srv.session()!, RESULT, CALL, "private", "")).toThrow("a label's owner must not be empty");
  });
  it("theResponseChainEndsAtTheCaller", () => {
    const { srv } = setup();
    const att = readAttestation((srv.attest(srv.session()!, RESULT, { ...CALL, caller: "pi" }, "public")._meta as Record<string, string>)[META_ATTESTATION]!);
    expect(att.chain.map((s) => s.rcv)).toEqual(["github-tools", "pi"]);
    expect(att.chain.map((s) => s.v)).toEqual([5, 5]);
  });
  // wire.md, The proof commitment: in an MCP response chain the stamp that hands to the last signer commits to the
  // proof the server sends for its own route, and every response stamp holds ""
  it("theEntrysStampCommitsToTheRouteProofAndTheResponseStampToNone", () => {
    const { cfg, srv } = setup();
    const att = readAttestation((srv.attest(srv.session()!, RESULT, CALL, "public")._meta as Record<string, string>)[META_ATTESTATION]!);
    const [entry, last] = att.chain;
    expect(att.proof).toEqual(cfg.routeProof);
    expect(entry!.proof).toBe(commitProof(cfg.routeProof));
    expect(entry!.proof).not.toBe("");
    expect(last!.proof).toBe("");
    expect(entry!.prev).toBe("");
    expect(last!.prev).toBe(prevOf(entry!.sig));
    expect(last!.prev).not.toBe(entry!.sig);
  });
  it("anAttestationWhoseProofWasSwappedOnTheWayIsProofMismatchForTheClient", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "public");
    const token = (out._meta as Record<string, string>)[META_ATTESTATION]!;
    const att = readToken(token) as { proof: { rootId: string } };
    const swapped = { ...out, _meta: { [META_ATTESTATION]: writeToken({ ...att, proof: { ...att.proof, rootId: "another" } }) } };
    const args = [{ rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!] as const;
    expect(client.verify(swapped, ...args).reason).toBe("PROOF_MISMATCH");
    // it spent no nonce key: the response as the server sent it verifies afterwards
    expect(client.verify(out, ...args).reason).toBe("OK");
  });
  it("aResponseForAnotherCallerDoesNotVerifyForThisClient", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, { ...CALL, caller: "other" }, "public");
    expect(client.verify(out, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!).reason).toBe("BINDING_MISMATCH");
  });
  it("attestLabelsButLeavesTheServedClassesToHandleToolCall", () => {
    const { srv } = setup();
    srv.attest(srv.session()!, RESULT, CALL, "third-party");
    expect(srv.session()!.served.size).toBe(0);
  });
  it("replayedResponseIsRejected", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "public");
    const args = [{ rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!] as const;
    expect(client.verify(out, ...args).reason).toBe("OK");
    expect(client.verify(out, ...args).reason).toBe("REPLAY");
  });
  it("tamperedContentIsBindingMismatch", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "private");
    const tampered: CallToolResult = { ...out, content: [{ type: "text", text: "hello, edited" }] };
    expect(client.verify(tampered, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!).reason).toBe("BINDING_MISMATCH");
  });
  it("responseIntoOtherSessionRejected", () => {
    const { srv, client: clientA, reply: replyA } = setup();
    const outA = srv.attest(srv.session()!, RESULT, CALL, "public");
    const clientB = makeClient();
    const replyB = handshake(srv, clientB.request());
    expect(clientB.acceptReply(replyB, replyA.serverPolicyKey)).toBe(true);
    expect(replyB.sess).not.toBe(replyA.sess);
    const v = clientB.verify(outA, { rid: CALL.rid, callId: CALL.callId }, replyB.serverKeyring, replyB.serverRoot!);
    expect(v.reason).not.toBe("OK");
    expect(v.reason).toBe("SESSION_UNKNOWN");
    expect(v.entries).toEqual([{ cls: "local-untrusted", src: "server:github", h: bindResult(RESULT) }]);
    // the response still verifies in the session it was made for
    expect(clientA.verify(outA, { rid: CALL.rid, callId: CALL.callId }, replyA.serverKeyring, replyA.serverRoot!).reason).toBe("OK");
  });
  it("staleResponseIsExpired", () => {
    const { srv, client, reply } = setup();
    const out = srv.attest(srv.session()!, RESULT, CALL, "public");
    const v = client.verify(out, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!, Date.now() + 60_000);
    expect(v.reason).toBe("EXPIRED");
  });
  it("clientCallParamsVerifyOnServer", () => {
    const { srv, client } = setup();
    const s = srv.session()!;
    const params = client.callParams("list_issues", { owner: "o", repo: "r" }, [{ cls: "public", src: "x", h: "h" }]);
    const policyNotAfter = earliestNotAfter(s.request.clientRoot!.notAfter, s.request.clientKeyringNotAfter);
    const r = verifyCall(params, { serverId: "github" }, {
      keyrings: [{ keys: s.request.clientKeyring, notAfter: policyNotAfter }],
      roots: [{ root: decode(s.request.clientRoot!.root), rootId: s.request.clientRoot!.rootId, notAfter: policyNotAfter }],
      allowedOrigins: ["session"],
      sess: s.sess,
      nonces: s.nonces,
      now: Date.now(),
      policyNotAfter,
      extensions: ACTS,
    });
    expect(r.result.reason).toBe("OK");
  });
  it("attestUsesVerifiedSession", () => {
    const { srv } = setup();
    // a session that is not the current one, as when a new handshake lands mid-call
    const other = { ...srv.session()!, sess: "verified-session-id", served: new Set<InfluenceClass>() };
    expect(other.sess).not.toBe(srv.session()!.sess);
    const out = srv.attest(other, RESULT, CALL, "private");
    const att = readAttestation((out._meta as Record<string, string>)[META_ATTESTATION]!);
    expect(att.chain.map((s) => s.sess)).toEqual(["verified-session-id", "verified-session-id"]);
  });
});

describe("call check", () => {
  function attested(tools?: string[], over: Partial<ServerPolicy> = {}) {
    const srv = new McpServerSession({ ...serverConfig(), ...over }, RULES, ACTS, Date.now);
    const client = makeClient({ tools });
    const reply = handshake(srv, client.request());
    expect(client.acceptReply(reply, reply.serverPolicyKey)).toBe(true);
    return { srv, client };
  }
  it("aCallWhoseMetaHoldsValuesIsChainMissing", async () => {
    // a peer that sends each _meta member as the value its token holds
    const { srv, client } = attested(["list_issues"]);
    const params = client.callParams("list_issues", { owner: "o", repo: "r" }, []);
    const meta = params._meta as Record<string, unknown>;
    const values = Object.fromEntries(Object.entries(meta).map(([k, v]) => [k, k === META_CALL_ID ? v : readToken(v as string)]));
    expect(srv.checkCall({ ...params, _meta: values })).toMatchObject({ reason: "CHAIN_MISSING", caller: "", handOver: null });
    const out = await srv.handleToolCall({ ...params, _meta: values }, { isWrite: false, publicDestination: false, trustedRecord: false }, "enforce", () => ({ result: RESULT, cls: "public" }));
    expect(out).toMatchObject({ verdict: "CHAIN_MISSING", ran: false, verified: null });
    // the tokens themselves verify
    expect(srv.checkCall(params).reason).toBe("OK");
  });
  it("checkCallNeedsAnAttestedSession", () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    expect(() => srv.checkCall({ name: "list_issues" })).toThrow(/attested session/);
    handshake(srv, makeClient({ withRoot: false }).request());
    expect(() => srv.checkCall({ name: "list_issues" })).toThrow(/attested session/);
  });
  it("aVerifiedCallCarriesItsHandOver", () => {
    const { srv, client } = attested();
    const influence: InfluenceEntry[] = [{ cls: "private", src: "x", h: "h" }];
    const r = srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, influence, { rid: "rid-9", callId: "call-9" }));
    expect(r).toMatchObject({ reason: "OK", rid: "rid-9", callId: "call-9" });
    expect(r.handOver).toEqual(new Map([[INFLUENCE, [{ svc: "session", items: [] }, { svc: "pi", items: influence }]]]));
    expect(r.session).toBe(srv.session());
  });
  it("aVerifiedCallNamesItsCaller", () => {
    const { srv, client } = attested(["list_issues"]);
    expect(srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, [])).caller).toBe("pi");
    const params = client.callParams("list_issues", { owner: "o", repo: "r" }, []);
    expect(srv.checkCall({ ...params, arguments: { owner: "x" } })).toMatchObject({ reason: "BINDING_MISMATCH", caller: "" });
    expect(srv.checkCall(client.callParams("create_branch", { owner: "o", repo: "r", branch: "x" }, []))).toMatchObject({
      reason: "CLIENT_PATH_NOT_ALLOWED",
      caller: "",
    });
  });
  it("pathNotAllowedIsReportedAsTheClients", () => {
    const { srv, client } = attested(["list_issues"]);
    const r = srv.checkCall(client.callParams("create_branch", { owner: "o", repo: "r", branch: "x" }, [{ cls: "private", src: "x", h: "h" }]));
    expect(r.reason).toBe("CLIENT_PATH_NOT_ALLOWED");
    expect(r.handOver).toBeNull();
  });
  it("theVerifiersSuspectIsKeptWhateverTheReasonIsCalled", () => {
    // verification.md, A tool call, on the server, step 4: "The result is otherwise unchanged, its suspect included."
    // A call's unproven route is reached only with the proof its last stamp committed to, so it names that signer.
    const { srv, client } = attested(["list_issues"]);
    const unproven = srv.checkCall(client.callParams("create_branch", { owner: "o", repo: "r", branch: "x" }, []));
    expect(unproven).toMatchObject({ reason: "CLIENT_PATH_NOT_ALLOWED", suspectSvc: "pi", caller: "" });
    expect(unproven.suspectInst).not.toBe("");
    const ok = srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, []));
    expect(ok).toMatchObject({ reason: "OK", suspectSvc: "pi", suspectInst: unproven.suspectInst, caller: "pi" });
    // every other refusal names no one: an MCP server passes no peer
    const params = client.callParams("list_issues", { owner: "o", repo: "r" }, []);
    expect(srv.checkCall({ ...params, arguments: { owner: "x" } })).toMatchObject({ reason: "BINDING_MISMATCH", suspectSvc: "", suspectInst: "" });
  });
  it("checkCallUsesThePolicyServerId", () => {
    // the client's calls name mcp:github.<tool> as their receiver, so a server with another id refuses them
    const { srv, client } = attested(undefined, { serverId: "elsewhere" });
    expect(srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, [])).reason).toBe("BINDING_MISMATCH");
  });
  it("undecodableClientRootIsChainMissing", () => {
    const { srv, client } = attested();
    srv.session()!.request.clientRoot!.root = "not base64url!";
    const r = srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, []));
    expect(r).toMatchObject({ reason: "CHAIN_MISSING", rid: "", callId: "", handOver: null, caller: "" });
  });
  it("anOriginOutsideClientOriginsIsBadOrigin", () => {
    const { srv, client } = attested(["list_issues"], { clientOrigins: ["somebody-else"] });
    expect(srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, []))).toMatchObject({ reason: "BAD_ORIGIN", caller: "" });
  });
  it("anyListedOriginIsAccepted", () => {
    const { srv, client } = attested(["list_issues"], { clientOrigins: ["somebody-else", "session"] });
    expect(srv.checkCall(client.callParams("list_issues", { owner: "o", repo: "r" }, [])).reason).toBe("OK");
  });
  it("attestSignsThePolicyHops", () => {
    const srv = new McpServerSession(serverSetup(["edge", "tools"]).cfg, RULES, ACTS, Date.now);
    handshake(srv, makeClient().request());
    const att = readAttestation((srv.attest(srv.session()!, RESULT, CALL, "public")._meta as Record<string, string>)[META_ATTESTATION]!);
    expect(att.chain.map((s) => s.svc)).toEqual(["edge", "tools"]);
    expect(att.chain.map((s) => s.inst)).toEqual(["mock-github-1", "mock-github-1"]);
    expect(att.chain.map((s) => s.rcv)).toEqual(["tools", "pi"]);
  });
});

describe("handleToolCall", () => {
  const READ = { isWrite: false, publicDestination: false, trustedRecord: false };
  const PUBLIC_WRITE = { isWrite: true, publicDestination: true, trustedRecord: false };
  const ARGS = { owner: "o", repo: "r" };
  /** Private content and third-party content together: a public write is refused. */
  const TAINTED_PRIVATE: InfluenceEntry[] = [
    { cls: "private", src: "x", h: "h", owner: "o" },
    { cls: "third-party", src: "y", h: "h2" },
  ];
  const meta = (r: object): Record<string, any> => (r as { _meta?: Record<string, any> })._meta ?? {};
  /** The verdict a result's `_meta` carries, read from its token. */
  const verdictOf = (r: object) => readVerdict(meta(r)[META_VERDICT]);

  function open(tools: string[], withRoot = true) {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const client = makeClient({ tools, withRoot });
    const reply = handshake(srv, client.request());
    client.acceptReply(reply, reply.serverPolicyKey);
    return { srv, client };
  }

  it("aVerifiedOkCallRunsAndIsAttested", async () => {
    const { srv, client } = open(["list_issues"]);
    let ran = 0;
    const out = await srv.handleToolCall(client.callParams("list_issues", ARGS, [], { rid: "r-1", callId: "c-1" }), READ, "enforce", () => {
      ran++;
      return { result: RESULT, cls: "public" };
    });
    expect(ran).toBe(1);
    expect(out).toMatchObject({ verdict: "OK", ran: true, verified: { reason: "OK", rid: "r-1", callId: "c-1" } });
    expect(readAttestation(meta(out.result)[META_ATTESTATION]).blocks[1]!.items[INFLUENCE]).toEqual([{ cls: "public", cid: expect.any(String) }]);
    expect(meta(out.result)[META_VERDICT]).toBeUndefined();
    expect(srv.session()!.served).toEqual(new Set(["public"]));
  });

  it("theOwnerARunGivesIsOnTheLabelAndTheServedClassKeepsNone", async () => {
    const { srv, client } = open(["list_issues"]);
    const out = await srv.handleToolCall(client.callParams("list_issues", ARGS, []), READ, "enforce", () => ({ result: RESULT, cls: "private", owner: "payments" }));
    expect(readAttestation(meta(out.result)[META_ATTESTATION]).blocks[1]!.items[INFLUENCE]).toEqual([{ cls: "private", cid: expect.any(String), owner: "payments" }]);
    expect(srv.session()!.served).toEqual(new Set(["private"]));
  });

  it("anUnsafeSessionRunsAReadUnattestedAndRefusesAListedWrite", async () => {
    const { srv, client } = open(["list_issues", "create_pull_request"], false);
    expect(srv.session()!.status).toBe("unsafe");
    const read = await srv.handleToolCall(client.callParams("list_issues", ARGS, []), READ, "enforce", () => ({ result: RESULT, cls: "public" }));
    expect(read).toMatchObject({ verdict: "OK", ran: true, verified: null });
    expect(meta(read.result)[META_ATTESTATION]).toBeUndefined();
    let ran = false;
    const write = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, []), PUBLIC_WRITE, "enforce", () => {
      ran = true;
      return { result: RESULT, cls: "public" };
    });
    expect(ran).toBe(false);
    expect(write).toMatchObject({ verdict: "UNSAFE_SESSION", ran: false });
    expect(write.result).toMatchObject({ isError: true, _meta: { [META_VERDICT]: writeToken({ reason: "UNSAFE_SESSION" }) } });
  });

  it("enforceRefusesWithOnlyTheReasonAndDoesNotAttest", async () => {
    const { srv, client } = open(["list_issues", "create_pull_request"]);
    const influence = TAINTED_PRIVATE;
    let ran = false;
    const out = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, influence), PUBLIC_WRITE, "enforce", () => {
      ran = true;
      return { result: RESULT, cls: "public" };
    });
    expect(ran).toBe(false);
    expect(out).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: false, verified: { reason: "OK" } });
    expect(out.result).toEqual({
      content: [{ type: "text", text: "Paztport refused this call: INFLUENCE_DENIED" }],
      isError: true,
      _meta: { [META_VERDICT]: writeToken({ reason: "INFLUENCE_DENIED" }) },
    });
    expect(srv.session()!.served.size).toBe(0);
  });

  it("auditRunsTheCallAndNotesTheReasonWithAudit", async () => {
    const { srv, client } = open(["list_issues", "create_pull_request"]);
    const influence = TAINTED_PRIVATE;
    const seen: string[] = [];
    const out = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, influence), PUBLIC_WRITE, "audit", ({ verdict }) => {
      seen.push(verdict);
      return { result: RESULT, cls: "public" };
    });
    expect(seen).toEqual(["INFLUENCE_DENIED"]);
    expect(out).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: true });
    expect(verdictOf(out.result)).toEqual({ reason: "INFLUENCE_DENIED", audit: true });
    expect(meta(out.result)[META_ATTESTATION]).toBeDefined();
  });

  it("theClassesServedAreEveryResultsInTheSession", async () => {
    const { srv, client } = open(["list_issues"]);
    const call = (callId: string, cls: "third-party" | "private") =>
      srv.handleToolCall(client.callParams("list_issues", ARGS, [], { rid: `r-${callId}`, callId }), READ, "enforce", () => ({ result: RESULT, cls }));
    expect([...srv.session()!.served]).toEqual([]);
    await call("c-1", "third-party");
    await call("c-2", "private");
    await call("c-3", "third-party");
    expect(srv.session()!.served).toEqual(new Set(["third-party", "private"]));
    // a new handshake starts a new session with nothing served
    handshake(srv, client.request());
    expect(srv.session()!.served.size).toBe(0);
  });

  it("auditServesTheClassOfACallThatFailedVerification", async () => {
    // influence.md, Over MCP: every class served, so private data returned unattested still counts
    const { srv, client } = open(["list_issues", "create_pull_request"]);
    const params = client.callParams("list_issues", ARGS, []);
    const failed = await srv.handleToolCall({ ...params, arguments: { owner: "x" } }, READ, "audit", () => ({ result: RESULT, cls: "private" }));
    expect(failed).toMatchObject({ verdict: "BINDING_MISMATCH", ran: true, verified: null });
    expect(meta(failed.result)[META_ATTESTATION]).toBeUndefined();
    expect(srv.session()!.served).toEqual(new Set(["private"]));
    // a verified public write whose chain holds one local-untrusted entry: refused by the served private class, noted
    let ran = false;
    const untrusted: InfluenceEntry[] = [{ cls: "local-untrusted", src: "server:github", h: "h1" }];
    const write = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, untrusted), PUBLIC_WRITE, "audit", () => {
      ran = true;
      return { result: RESULT, cls: "public" };
    });
    expect(ran).toBe(true);
    expect(write).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: true, verified: { reason: "OK" } });
    expect(verdictOf(write.result)).toEqual({ reason: "INFLUENCE_DENIED", audit: true });
  });

  it("anUnsafeSessionNeedsNoClass", async () => {
    const { srv, client } = open(["list_issues"], false);
    expect(srv.session()!.status).toBe("unsafe");
    const out = await srv.handleToolCall(client.callParams("list_issues", ARGS, []), READ, "enforce", () => ({ result: RESULT }));
    expect(out).toMatchObject({ verdict: "OK", ran: true, verified: null });
    expect(srv.session()!.served.size).toBe(0);
    const none = await srv.handleToolCall({ name: "list_issues", arguments: ARGS }, READ, "enforce", () => ({ result: RESULT }));
    expect(none).toMatchObject({ verdict: "OK", ran: true });
  });

  describe("a write into the server's trusted records", () => {
    // update_file is in no disabled list: the trusted-records rule alone decides it.
    const RECORD = { isWrite: true, publicDestination: false, trustedRecord: true };
    const UNTRUSTED: InfluenceEntry[] = [{ cls: "third-party", src: "server:confluence", h: "h1" }];
    const counting = () => {
      const seen: string[] = [];
      return { seen, run: ({ verdict }: { verdict: string }) => (seen.push(verdict), { result: RESULT, cls: "public" as const }) };
    };

    it("runsWhereNothingUntrustedShapedTheCall", async () => {
      const { srv, client } = open(["update_file"]);
      const trusted: InfluenceEntry[] = [{ cls: "private", src: "server:jira", h: "h1", owner: "someone-else" }];
      const { seen, run } = counting();
      const out = await srv.handleToolCall(client.callParams("update_file", ARGS, trusted), RECORD, "enforce", run);
      expect(seen).toEqual(["OK"]);
      expect(out).toMatchObject({ verdict: "OK", ran: true, verified: { reason: "OK" } });
    });

    it("isRefusedWhereUntrustedContentShapedTheCallThoughTheDestinationIsNotPublic", async () => {
      const { srv, client } = open(["update_file"]);
      const { seen, run } = counting();
      const out = await srv.handleToolCall(client.callParams("update_file", ARGS, UNTRUSTED), RECORD, "enforce", run);
      expect(seen).toEqual([]);
      expect(out).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: false, verified: { reason: "OK" } });
      // the same call writing no trusted record runs: the fact, not the tool, is what the rule reads
      const plain = await srv.handleToolCall(
        client.callParams("update_file", ARGS, UNTRUSTED, { rid: "r-2", callId: "c-2" }), { ...RECORD, trustedRecord: false }, "enforce", run,
      );
      expect(plain).toMatchObject({ verdict: "OK", ran: true });
    });

    it("isRefusedByAnUntrustedClassTheServerServedThatTheClientDidNotRecord", async () => {
      const { srv, client } = open(["list_issues", "update_file"]);
      await srv.handleToolCall(client.callParams("list_issues", ARGS, [], { rid: "r-1", callId: "c-1" }), READ, "enforce", () => ({ result: RESULT, cls: "third-party" }));
      const { seen, run } = counting();
      const out = await srv.handleToolCall(client.callParams("update_file", ARGS, [], { rid: "r-2", callId: "c-2" }), RECORD, "enforce", run);
      expect(seen).toEqual([]);
      expect(out).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: false });
    });

    it("auditRunsItAndNotesTheRefusal", async () => {
      const { srv, client } = open(["update_file"]);
      const { seen, run } = counting();
      const out = await srv.handleToolCall(client.callParams("update_file", ARGS, UNTRUSTED), RECORD, "audit", run);
      expect(seen).toEqual(["INFLUENCE_DENIED"]);
      expect(out).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: true });
      expect(verdictOf(out.result)).toEqual({ reason: "INFLUENCE_DENIED", audit: true });
    });

    it("isRefusedInAnUnsafeSessionThoughItsToolIsNotDisabled", async () => {
      expect(RULES.disabledWhenUnsafe).not.toContain("update_file");
      const { srv, client } = open(["update_file"], false);
      expect(srv.session()!.status).toBe("unsafe");
      const { seen, run } = counting();
      const out = await srv.handleToolCall(client.callParams("update_file", ARGS, []), RECORD, "enforce", run);
      expect(seen).toEqual([]);
      expect(out).toMatchObject({ verdict: "UNSAFE_SESSION", ran: false, verified: null });
      // the same tool writing no trusted record runs ungated there
      const plain = await srv.handleToolCall(client.callParams("update_file", ARGS, []), { ...RECORD, trustedRecord: false }, "enforce", run);
      expect(plain).toMatchObject({ verdict: "OK", ran: true });
      // audit notes it and runs the call
      const audited = await srv.handleToolCall(client.callParams("update_file", ARGS, []), RECORD, "audit", run);
      expect(audited).toMatchObject({ verdict: "UNSAFE_SESSION", ran: true });
      expect(verdictOf(audited.result)).toEqual({ reason: "UNSAFE_SESSION", audit: true });
    });

    it("isRefusedBeforeAnyHandshake", async () => {
      const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
      const { seen, run } = counting();
      const out = await srv.handleToolCall({ name: "update_file", arguments: ARGS }, RECORD, "enforce", run);
      expect(seen).toEqual([]);
      expect(out).toMatchObject({ verdict: "UNSAFE_SESSION", ran: false });
    });

    it("isNotReadByAServerThatDoesNotActOnInfluenceOrHasNoPaztportMaterial", async () => {
      // trusted records are the influence extension's: a server that does not act on it applies neither refusal
      const srv = new McpServerSession(serverConfig(), RULES, NO_EXTENSIONS, Date.now);
      const run = () => ({ result: RESULT });
      const before = await srv.handleToolCall({ name: "update_file", arguments: ARGS }, RECORD, "enforce", run);
      expect(before).toMatchObject({ verdict: "OK", ran: true });
      const none = await handleToolCall(null, RULES, { name: "update_file", arguments: ARGS }, RECORD, "enforce", run);
      expect(none).toMatchObject({ verdict: "OK", ran: true });
      // nor in a session it opened, attested or unsafe, with untrusted content in the call's block
      for (const withRoot of [true, false]) {
        const client = makeClient({ tools: ["update_file"], withRoot });
        const reply = handshake(srv, client.request());
        client.acceptReply(reply, reply.serverPolicyKey);
        expect(srv.session()!.status).toBe(withRoot ? "attested" : "unsafe");
        const out = await srv.handleToolCall(client.callParams("update_file", ARGS, UNTRUSTED), RECORD, "enforce", run);
        expect(out).toMatchObject({ verdict: "OK", ran: true });
      }
    });

    it("auditNotesACallThatFailedVerificationWithItsCodeAndDoesNotReachTheRule", async () => {
      const { srv, client } = open(["update_file"]);
      const params = client.callParams("update_file", ARGS, UNTRUSTED);
      const { seen, run } = counting();
      const out = await srv.handleToolCall({ ...params, arguments: { owner: "x" } }, RECORD, "audit", run);
      expect(seen).toEqual(["BINDING_MISMATCH"]);
      expect(out).toMatchObject({ verdict: "BINDING_MISMATCH", ran: true, verified: null });
    });
  });

  it("aFailedChainIsRefusedInEnforceAndNeverAttested", async () => {
    const { srv, client } = open(["list_issues"]);
    const params = client.callParams("list_issues", ARGS, []);
    const out = await srv.handleToolCall({ ...params, arguments: { owner: "x" } }, READ, "enforce", () => ({ result: RESULT, cls: "public" }));
    expect(out).toMatchObject({ verdict: "BINDING_MISMATCH", ran: false, verified: null });
    const audit = await srv.handleToolCall({ ...params, arguments: { owner: "x" } }, READ, "audit", () => ({ result: RESULT, cls: "public" }));
    expect(audit.ran).toBe(true);
    expect(meta(audit.result)[META_ATTESTATION]).toBeUndefined();
    expect(verdictOf(audit.result).audit).toBe(true);
  });

  it("destinationOwnerPassesThroughToTheDecision", async () => {
    const { srv, client } = open(["create_pull_request"]);
    const owned: InfluenceEntry[] = [
      { cls: "private", src: "x", h: "h", owner: "o" },
      { cls: "third-party", src: "y", h: "h2" },
    ];
    const run = () => ({ result: RESULT, cls: "public" as const });
    const same = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, owned), { ...PUBLIC_WRITE, destinationOwner: "o" }, "enforce", run);
    expect(same).toMatchObject({ verdict: "OK", ran: true });
    const other = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, owned), { ...PUBLIC_WRITE, destinationOwner: "elsewhere" }, "enforce", run);
    expect(other).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: false });
  });

  it("auditInAnUnsafeSessionRunsTheWriteUnattestedWithTheVerdict", async () => {
    const { srv, client } = open(["create_pull_request"], false);
    const out = await srv.handleToolCall(client.callParams("create_pull_request", ARGS, []), PUBLIC_WRITE, "audit", () => ({ result: RESULT, cls: "public" }));
    expect(out).toMatchObject({ verdict: "UNSAFE_SESSION", ran: true, verified: null });
    expect(verdictOf(out.result)).toEqual({ reason: "UNSAFE_SESSION", audit: true });
    expect(meta(out.result)[META_ATTESTATION]).toBeUndefined();
  });

  it("detailFromRunComesBackWithTheOutcome", async () => {
    const { srv, client } = open(["list_issues"]);
    const out = await srv.handleToolCall(client.callParams("list_issues", ARGS, []), READ, "enforce", () => ({ result: RESULT, cls: "public", detail: 42 }));
    if (out.ran) expect(out.detail).toBe(42);
    else throw new Error("expected the call to run");
  });

  describe("with no server session", () => {
    const params = { name: "create_pull_request", arguments: ARGS };
    const run = () => ({ result: RESULT, cls: "public" as const });
    it("enforceRefusesAListedWriteUnsafeSession", async () => {
      const out = await handleToolCall(null, RULES, params, PUBLIC_WRITE, "enforce", run);
      expect(out).toMatchObject({ verdict: "UNSAFE_SESSION", ran: false, verified: null });
      expect(out.result).toMatchObject({ isError: true, _meta: { [META_VERDICT]: writeToken({ reason: "UNSAFE_SESSION" }) } });
    });
    it("auditRunsItWithTheNote", async () => {
      const out = await handleToolCall(null, RULES, params, PUBLIC_WRITE, "audit", run);
      expect(out).toMatchObject({ verdict: "UNSAFE_SESSION", ran: true, verified: null });
      expect(verdictOf(out.result)).toEqual({ reason: "UNSAFE_SESSION", audit: true });
      expect(meta(out.result)[META_ATTESTATION]).toBeUndefined();
    });
    it("aReadRunsUnattested", async () => {
      const out = await handleToolCall(null, RULES, { name: "list_issues", arguments: ARGS }, READ, "enforce", run);
      expect(out).toMatchObject({ verdict: "OK", ran: true });
      expect(meta(out.result)).toEqual({});
    });
  });

  it("noHandshakeIsAnUnsafeSession", async () => {
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    const out = await srv.handleToolCall({ name: "create_pull_request", arguments: ARGS }, PUBLIC_WRITE, "enforce", () => ({ result: RESULT, cls: "public" }));
    expect(out).toMatchObject({ verdict: "UNSAFE_SESSION", ran: false });
  });
});

describe("a server's extensions", () => {
  const PUBLIC_WRITE = { isWrite: true, publicDestination: true, trustedRecord: false };
  const ARGS = { owner: "o", repo: "r" };
  const meta = (r: object): Record<string, any> => (r as { _meta?: Record<string, any> })._meta ?? {};
  const run = () => ({ result: RESULT, cls: "public" as const });

  /** A server acting on `extensions` in an attested session with a client, and what it passed to `warn`. */
  function open(extensions = ACTS) {
    const warned: string[] = [];
    const srv = new McpServerSession(serverConfig(), RULES, extensions, Date.now, (m) => warned.push(m));
    const client = makeClient({ tools: ["list_issues", "create_pull_request"] });
    const reply = handshake(srv, client.request());
    expect(client.acceptReply(reply, reply.serverPolicyKey)).toBe(true);
    return { srv, client, reply, warned };
  }

  it("theReplyListsWhatTheServerActsOn", () => {
    expect(open().reply.extensions).toEqual([INFLUENCE]);
    expect(open(NO_EXTENSIONS).reply.extensions).toEqual([]);
    // in either status
    const srv = new McpServerSession(serverConfig(), RULES, ACTS, Date.now);
    expect(handshake(srv, makeClient({ withRoot: false }).request())).toMatchObject({ status: "unsafe", extensions: [INFLUENCE] });
  });

  it("aPublicWriteWhoseOriginBlockDoesNotNameInfluenceIsRefusedWhateverTheEntriesSay", async () => {
    const { srv, client } = open();
    const trusted: InfluenceEntry[] = [{ cls: "public", src: "x", h: "h" }];
    const silentOrigin = client.callParams("create_pull_request", ARGS, [], { blocks: [EMPTY_BLOCK, influenceBlock(trusted)] });
    let ran = false;
    const out = await srv.handleToolCall(silentOrigin, PUBLIC_WRITE, "enforce", () => ((ran = true), run()));
    expect(out).toMatchObject({ verdict: "INFLUENCE_DENIED", ran: false, verified: { reason: "OK" } });
    expect(ran).toBe(false);
    // a block that only requires influence does not name it either
    const passAlong = client.callParams("create_pull_request", ARGS, [], {
      blocks: [makeBlock({}, [INFLUENCE]), influenceBlock(trusted)],
    });
    expect((await srv.handleToolCall(passAlong, PUBLIC_WRITE, "enforce", run)).verdict).toBe("INFLUENCE_DENIED");
    // both naming it, with no untrusted entry, the write runs
    const named = client.callParams("create_pull_request", ARGS, trusted);
    expect(await srv.handleToolCall(named, PUBLIC_WRITE, "enforce", run)).toMatchObject({ verdict: "OK", ran: true });
  });

  it("anItemThatIsNotAnEntryIsInfluenceMismatchAndItsSignerIsLogged", async () => {
    const { srv, client, warned } = open();
    const bad = () => client.callParams("create_pull_request", ARGS, [], {
      blocks: [influenceBlock([]), makeBlock({ [INFLUENCE]: [{ cls: "public", src: "x", h: "h", owner: "" }] })],
    });
    let ran = false;
    const out = await srv.handleToolCall(bad(), PUBLIC_WRITE, "enforce", () => ((ran = true), run()));
    expect(out).toMatchObject({ verdict: "INFLUENCE_MISMATCH", ran: false, verified: { reason: "OK" } });
    expect(ran).toBe(false);
    expect(out.result).toMatchObject({ isError: true, _meta: { [META_VERDICT]: writeToken({ reason: "INFLUENCE_MISMATCH" }) } });
    expect(warned).toHaveLength(1);
    expect(warned[0]).toContain("INFLUENCE_MISMATCH");
    expect(warned[0]).toContain("signed by pi");
    // in audit the tool runs, and the verdict notes it
    const audit = await srv.handleToolCall(bad(), PUBLIC_WRITE, "audit", run);
    expect(audit).toMatchObject({ verdict: "INFLUENCE_MISMATCH", ran: true });
    expect(readVerdict(meta(audit.result)[META_VERDICT])).toEqual({ reason: "INFLUENCE_MISMATCH", audit: true });
    expect(warned).toHaveLength(2);
  });

  it("aCallThatFailsVerificationGetsItsCodeBeforeAnyItemIsRead", async () => {
    const { srv, client, warned } = open();
    const params = client.callParams("create_pull_request", ARGS, [], {
      blocks: [influenceBlock([]), makeBlock({ [INFLUENCE]: ["not an entry"] })],
    });
    const out = await srv.handleToolCall({ ...params, arguments: { owner: "x" } }, PUBLIC_WRITE, "enforce", run);
    expect(out).toMatchObject({ verdict: "BINDING_MISMATCH", ran: false, verified: null });
    expect(warned).toEqual([]);
  });

  it("aCallWhoseLastBlockRequiresAnExtensionTheServerDoesNotActOnIsExtensionRequired", async () => {
    const { srv, client } = open();
    const params = client.callParams("list_issues", ARGS, [], {
      blocks: [influenceBlock([]), makeBlock({ [INFLUENCE]: [] }, ["example"])],
    });
    const out = await srv.handleToolCall(params, { isWrite: false, publicDestination: false, trustedRecord: false }, "enforce", run);
    expect(out).toMatchObject({ verdict: "EXTENSION_REQUIRED", ran: false, verified: null });
  });

  it("aServerThatActsOnNoExtensionRunsAPublicWriteUnderAnyBlocksAndAttestsWithEmptyBlocks", async () => {
    const { srv, client } = open(NO_EXTENSIONS);
    const tainted: InfluenceEntry[] = [{ cls: "private", src: "x", h: "h" }, { cls: "third-party", src: "y", h: "h2" }];
    for (const blocks of [
      [EMPTY_BLOCK, EMPTY_BLOCK],
      [influenceBlock([]), influenceBlock(tainted)],
      [EMPTY_BLOCK, makeBlock({ [INFLUENCE]: ["not an entry"] })],
    ] as const) {
      const out = await srv.handleToolCall(
        client.callParams("create_pull_request", ARGS, [], { blocks }), PUBLIC_WRITE, "enforce", () => ({ result: RESULT }),
      );
      expect(out).toMatchObject({ verdict: "OK", ran: true });
      const att = readAttestation(meta(out.result)[META_ATTESTATION]);
      expect(att.blocks).toEqual([EMPTY_BLOCK, EMPTY_BLOCK]);
      expect(att.chain.map((stamp) => stamp.ext)).toEqual(["", ""]);
    }
    expect(srv.session()!.served.size).toBe(0);
    // and in an unsafe session it still refuses what its list disables
    const unsafe = new McpServerSession(serverConfig(), RULES, NO_EXTENSIONS, Date.now);
    handshake(unsafe, makeClient({ withRoot: false }).request());
    const refused = await unsafe.handleToolCall({ name: "create_pull_request", arguments: ARGS }, PUBLIC_WRITE, "enforce", run);
    expect(refused).toMatchObject({ verdict: "UNSAFE_SESSION", ran: false });
  });

  it("aServerThatActsOnInfluenceThrowsForAResultWithNoClass", async () => {
    const { srv, client } = open();
    const params = client.callParams("list_issues", ARGS, []);
    await expect(srv.handleToolCall(params, { isWrite: false, publicDestination: false, trustedRecord: false }, "enforce", () => ({ result: RESULT })))
      .rejects.toThrow("a server that acts on influence needs the class of every result");
  });

  it("aVerifiedCallWithNoInfluenceInItsHandOverIsAFaultThatRunsNothing", async () => {
    // only a fault in this SDK reaches it: a check result whose hand-over lacks influence, built by hand
    const { srv, client } = open();
    const check = srv.checkCall.bind(srv);
    srv.checkCall = (params) => ({ ...check(params), handOver: new Map() });
    let ran = false;
    for (const mode of ["enforce", "audit"] as const) {
      await expect(srv.handleToolCall(client.callParams("list_issues", ARGS, []), PUBLIC_WRITE, mode, () => ((ran = true), run())))
        .rejects.toThrow("a verified call's hand-over holds no influence");
    }
    expect(ran).toBe(false);
    expect(srv.session()!.served.size).toBe(0);
  });

  it("aCallWithNoBlocksIsEveryBlockEmpty", async () => {
    const { srv, client } = open();
    // stamped over empty blocks and sent without the token: at a server that acts on influence no stamp names it
    const params = client.callParams("create_pull_request", ARGS, [], { blocks: [EMPTY_BLOCK, EMPTY_BLOCK], sent: null });
    expect(Object.hasOwn(params._meta as object, META_EXTENSIONS)).toBe(false);
    expect((await srv.handleToolCall(params, PUBLIC_WRITE, "enforce", run)).verdict).toBe("INFLUENCE_DENIED");
  });
});
