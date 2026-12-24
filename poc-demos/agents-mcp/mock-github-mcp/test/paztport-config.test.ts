// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { execFileSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import {
  buildPolicy, canonicalize, decode, encode, extensionSettings, generateKeyPair, readSessionReply, sign, signReplyCert, signKeyring, signRoot, utf8, verifyRoot,
  verifySessionReply,
} from "@paztport/core";
import { McpServerSession, type ServerPolicy, type SessionRules } from "@paztport/mcp";
import type { CallToolResult } from "../src/mcp.ts";
import { loadServerConfig } from "../src/paztport.ts";
import { CLIENT_POLICY, makeClient, sessionParams } from "./helpers/client.ts";

const RULES: SessionRules = {
  disabledWhenUnsafe: ["create_branch", "create_or_update_file", "push_files", "create_pull_request", "add_issue_comment"],
};

const DAY_MS = 86_400_000;
const REGENERATE = "regenerate the demo keys with npm run setup-demo -- --force";
/** The SDK's refusal of a key file or pin that holds no key text (keyTextOf). */
const EARLIER = "a key that names no signature suite was written for an earlier wire version, so make new keys";
const NOT_KEY_TEXT = `not a key text (<suite>.<base64url>): ${EARLIER}`;
/** A key as protocol version 4 wrote it: the base64url alone, naming no suite. */
const version4 = (key: string): string => key.slice("ed25519.".length);
/** When the server's root and keyring stop being valid: 2100-01-01. */
const NOT_AFTER = 4_102_444_800_000;

/** A consistent server config and the policy private key that signed it, which the server itself never holds. */
function serverSetup(): { cfg: ServerPolicy; policyPrivateKey: string } {
  const policy = generateKeyPair();
  const entry = generateKeyPair();
  const tools = generateKeyPair();
  const { signedRoot, bundles } = buildPolicy([["mcp-entry", "github-tools"]], 8, policy.privateKey, NOT_AFTER);
  const ring = signKeyring({ "mcp-entry": entry.publicKey, "github-tools": tools.publicKey }, policy.publicKey, policy.privateKey, NOT_AFTER);
  const cfg: ServerPolicy = {
    policyPublicKey: policy.publicKey,
    signingKeys: { "mcp-entry": entry.privateKey, "github-tools": tools.privateKey },
    keyring: ring.services,
    keyringSig: ring.sig,
    keyringNotAfter: ring.notAfter!,
    replyCert: signReplyCert(policy.publicKey, "mcp-entry", entry.publicKey, Date.now() + 30 * DAY_MS, policy.privateKey),
    signedRoot,
    routeProof: bundles["mcp-entry"]!.proofs["mcp-entry/github-tools"]!,
    inst: "mock-github-1",
    hops: ["mcp-entry", "github-tools"],
    serverId: "github",
    pinnedClientKeys: [CLIENT_POLICY.publicKey],
    clientOrigins: ["session"],
  };
  return { cfg, policyPrivateKey: policy.privateKey };
}

const serverConfig = (): ServerPolicy => serverSetup().cfg;

const RESULT: CallToolResult = { content: [{ type: "text", text: "hello" }] };
const CALL = { rid: "rid-1", callId: "call-1", name: "list_issues", args: { owner: "o", repo: "r" } };

describe("loadServerConfig", () => {
  const dirs: string[] = [];
  afterAll(() => dirs.forEach((d) => rmSync(d, { recursive: true, force: true })));
  it("loadServerConfigReadsPolicyToolOutput", async () => {
    const dir = mkdtempSync(join(tmpdir(), "paztport-cfg-"));
    dirs.push(dir);
    const tool = (f: string) => join(import.meta.dirname, "../../node_modules/@paztport/policy-tool/src", f);
    writeFileSync(join(dir, "paths.yaml"), "paths:\n  - [mcp-entry, github-tools]\n");
    execFileSync("node", [tool("keygen.ts"), "--out", dir, "--services", "mcp-entry,github-tools"], { stdio: "pipe" });
    execFileSync(
      "node",
      [tool("policy.ts"), "--paths", join(dir, "paths.yaml"), "--policy-key", join(dir, "policy.key"), "--out", dir, "--reply-cert-svc", "mcp-entry", "--keyring", join(dir, "keyring.json")],
      { stdio: "pipe" },
    );
    writeFileSync(join(dir, "client-policy.pub"), CLIENT_POLICY.publicKey + "\n");
    rmSync(join(dir, "policy.key"));
    const cfg = loadServerConfig(dir);
    expect(cfg.inst).toBe("mock-github-1");
    expect(Object.keys(cfg.keyring).sort()).toEqual(["github-tools", "mcp-entry"]);
    expect(verifyRoot(cfg.signedRoot, cfg.policyPublicKey)).toBe(true);
    expect(cfg.routeProof.rootId).toBe(cfg.signedRoot.rootId);
    // the tools write a window into each, and both windows are kept
    expect(cfg.signedRoot.notAfter).toEqual(expect.any(Number));
    expect(cfg.keyringNotAfter).toEqual(expect.any(Number));
    // the loaded config drives a full handshake and a verifiable response
    const srv = new McpServerSession(cfg, RULES, extensionSettings(["influence"]), Date.now);
    const client = makeClient();
    const reply = readSessionReply(srv.openSession(sessionParams(client.request())).reply);
    expect(reply.status).toBe("attested");
    expect(client.acceptReply(reply, cfg.policyPublicKey)).toBe(true);
    expect(reply.serverReplyCert).toEqual(cfg.replyCert);
    expect(reply.serverKeyringNotAfter).toBe(cfg.keyringNotAfter);
    // the response is attested by handleToolCall, the one place that records the class it serves
    const params = client.callParams(CALL.name, CALL.args, [], { rid: CALL.rid, callId: CALL.callId });
    const out = await srv.handleToolCall(params, { isWrite: false, publicDestination: false, trustedRecord: false }, "enforce", () => ({ result: RESULT, cls: "public" }));
    expect(out.verdict).toBe("OK");
    expect(srv.session()!.served).toEqual(new Set(["public"]));
    const v = client.verify(out.result, { rid: CALL.rid, callId: CALL.callId }, reply.serverKeyring, reply.serverRoot!);
    expect(v.reason).toBe("OK");
    expect(v.entries.map((e) => e.cls)).toEqual(["public"]);
  });

  /** The proof bundle file the policy tool writes for mcp-entry, holding `proof` for the server's route. */
  const bundleOf = (cfg: ServerPolicy, proof: unknown) => ({
    service: "mcp-entry", rootId: cfg.signedRoot.rootId, proofs: { "mcp-entry/github-tools": proof },
  });

  /** Writes cfg in the policy-tool file layout, after `tweak` edits the file contents. */
  function writeDir(cfg: ServerPolicy, tweak: (files: Record<string, unknown>) => void = () => {}): string {
    const dir = mkdtempSync(join(tmpdir(), "paztport-cfg-"));
    dirs.push(dir);
    const files: Record<string, unknown> = {
      "keyring.json": {
        services: { ...cfg.keyring }, policy: cfg.policyPublicKey, sig: cfg.keyringSig, notAfter: cfg.keyringNotAfter,
      },
      "reply-cert.json": cfg.replyCert,
      "mcp-entry.key": cfg.signingKeys["mcp-entry"],
      "github-tools.key": cfg.signingKeys["github-tools"],
      "root.json": cfg.signedRoot,
      "proofs-mcp-entry.json": bundleOf(cfg, cfg.routeProof),
      "client-policy.pub": cfg.pinnedClientKeys[0],
    };
    tweak(files);
    mkdirSync(dir, { recursive: true });
    for (const [name, v] of Object.entries(files)) {
      writeFileSync(join(dir, name), typeof v === "string" ? v + "\n" : JSON.stringify(v));
    }
    return dir;
  }

  it("loadServerConfigAcceptsConsistentFiles", () => {
    const cfg = serverConfig();
    const dir = writeDir(cfg);
    // the server holds no policy private key
    expect(existsSync(join(dir, "policy.key"))).toBe(false);
    expect(loadServerConfig(dir)).toEqual(cfg);
  });
  it("loadServerConfigTrimsExactlyTheJsonWhitespaceAroundKeyFiles", () => {
    const cfg = serverConfig();
    const dir = writeDir(cfg, (f) => {
      f["client-policy.pub"] = ` \t\r\n${cfg.pinnedClientKeys[0]}\r\n\t `;
      f["mcp-entry.key"] = `\r\n${cfg.signingKeys["mcp-entry"]}\t`;
    });
    expect(loadServerConfig(dir)).toEqual(cfg);
  });
  it.each([
    ["00A0", "\u00a0"], ["000B", "\u000b"], ["000C", "\u000c"], ["0085", "\u0085"], ["FEFF", "\ufeff"], ["3000", "\u3000"],
  ])("loadServerConfigRefusesKeyFilesSurroundedByU+%s", (_label, c) => {
    const cfg = serverConfig();
    const pin = writeDir(cfg, (f) => {
      f["client-policy.pub"] = `${c}${cfg.pinnedClientKeys[0]}${c}`;
    });
    // the character stays in the text, which is then no key text by its grammar
    expect(() => loadServerConfig(pin)).toThrow(`${pin}/client-policy.pub is ${NOT_KEY_TEXT}: ${REGENERATE}`);
    const key = writeDir(cfg, (f) => {
      f["github-tools.key"] = `${c}${cfg.signingKeys["github-tools"]}${c}`;
    });
    expect(() => loadServerConfig(key)).toThrow(`${key}/github-tools.key is ${NOT_KEY_TEXT}: ${REGENERATE}`);
  });
  it("loadServerConfigIgnoresAStalePolicyKey", () => {
    const cfg = serverConfig();
    const dir = writeDir(cfg, (f) => {
      f["policy.key"] = generateKeyPair().privateKey;
    });
    expect(loadServerConfig(dir)).toEqual(cfg);
  });
  it("loadServerConfigRefusesAKeyringWhoseSignatureFails", () => {
    const cfg = serverConfig();
    const tampered = writeDir(cfg, (f) => {
      (f["keyring.json"] as { services: Record<string, string> }).services["github-tools"] = generateKeyPair().publicKey;
    });
    expect(() => loadServerConfig(tampered)).toThrow(`server policy refused: the keyring is not signed by policyPublicKey (loaded from ${tampered}): ${REGENERATE}`);
    const unsigned = writeDir(cfg, (f) => {
      delete (f["keyring.json"] as { sig?: string }).sig;
    });
    expect(() => loadServerConfig(unsigned)).toThrow(
      `malformed keyring.json in ${unsigned}: no member sig: ${REGENERATE}`,
    );
    const other = writeDir(cfg, (f) => {
      (f["keyring.json"] as { sig: string }).sig = signKeyring(cfg.keyring, cfg.policyPublicKey, generateKeyPair().privateKey, NOT_AFTER).sig;
    });
    expect(() => loadServerConfig(other)).toThrow(`server policy refused: the keyring is not signed by policyPublicKey (loaded from ${other}): ${REGENERATE}`);
    // the keyring's window is covered by its signature when moved
    const moved = writeDir(cfg, (f) => {
      (f["keyring.json"] as { notAfter: number }).notAfter = NOT_AFTER + 1;
    });
    expect(() => loadServerConfig(moved)).toThrow(`server policy refused: the keyring is not signed by policyPublicKey (loaded from ${moved}): ${REGENERATE}`);
  });
  it.each([1.5, -1, 2 ** 53, "x", null, true])("loadServerConfigRefusesAWindowThatIsNotAnInteger %j", (bad) => {
    const ring = writeDir(serverConfig(), (f) => {
      (f["keyring.json"] as { notAfter: unknown }).notAfter = bad;
    });
    expect(() => loadServerConfig(ring)).toThrow(`malformed keyring.json in ${ring}: `);
    const root = writeDir(serverConfig(), (f) => {
      f["root.json"] = { ...(f["root.json"] as object), notAfter: bad };
    });
    expect(() => loadServerConfig(root)).toThrow(`malformed root.json in ${root}: `);
  });
  it("theLoaderDelegatesEveryJudgementToTheSdkCheck", () => {
    const source = readFileSync(join(import.meta.dirname, "../src/paztport.ts"), "utf8");
    for (const helper of ["verifyRoot", "provesPath", "keyPairMatches", "verifyKeyring", "isCurrent"]) {
      expect(source, helper).not.toContain(helper);
    }
    expect(source).toContain("checkServerPolicy(cfg, now)");
  });
  it("loadServerConfigRefusesFilesWithoutAWindowAsMalformed", () => {
    // each signed over its other fields alone, in version 5's bytes, so only the missing window refuses it
    const { cfg, policyPrivateKey } = serverSetup();
    const { rootId, root } = cfg.signedRoot;
    const ring = writeDir(cfg, (f) => {
      const k = f["keyring.json"] as { notAfter?: number; sig: string };
      delete k.notAfter;
      k.sig = encode(sign(policyPrivateKey, "paztport-keyring\n", utf8(canonicalize({ policy: cfg.policyPublicKey, services: cfg.keyring }))));
    });
    expect(() => loadServerConfig(ring)).toThrow(
      `malformed keyring.json in ${ring}: no member notAfter: ${REGENERATE}`,
    );
    const rootDir = writeDir(cfg, (f) => {
      f["root.json"] = { rootId, root, sig: encode(sign(policyPrivateKey, "paztport-root\n", utf8(canonicalize({ root, rootId })))) };
    });
    expect(() => loadServerConfig(rootDir)).toThrow(
      `malformed root.json in ${rootDir}: no member notAfter: ${REGENERATE}`,
    );
  });
  it("loadServerConfigRefusesAnExpiredRootWithTheFix", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const root = signRoot(decode(cfg.signedRoot.root), cfg.signedRoot.rootId, policyPrivateKey, 5_000);
    const dir = writeDir({ ...cfg, signedRoot: root });
    expect(() => loadServerConfig(dir, 5_001)).toThrow(`server policy refused: the root expired at 5000 (1970-01-01T00:00:05.000Z) (loaded from ${dir}): ${REGENERATE}`);
  });
  it("loadServerConfigRefusesAnExpiredKeyringWithTheFix", () => {
    const dir = writeDir(serverConfig());
    expect(() => loadServerConfig(dir, NOT_AFTER + 1)).toThrow(`server policy refused: the keyring expired at ${NOT_AFTER} (2100-01-01T00:00:00.000Z) (loaded from ${dir}): ${REGENERATE}`);
  });
  it("loadServerConfigNamesTheFixWhenTheReplyCertificateIsMissingOrMalformed", () => {
    const missing = writeDir(serverConfig(), (f) => {
      delete f["reply-cert.json"];
    });
    expect(() => loadServerConfig(missing)).toThrow(`${missing}/reply-cert.json is missing: ${REGENERATE}`);
    for (const bad of [{}, { ...serverConfig().replyCert, notAfter: 1.5 }, "not a certificate"]) {
      const dir = writeDir(serverConfig(), (f) => {
        f["reply-cert.json"] = JSON.stringify(bad);
      });
      expect(() => loadServerConfig(dir), JSON.stringify(bad)).toThrow(`${dir}/reply-cert.json is not a reply certificate: ${REGENERATE}`);
    }
  });
  // The keyring and the certificate are the files most easily left behind when keys are made again: one that holds
  // a key with no suite names the file, says what wrote it, and quotes no key.
  it("loadServerConfigSaysAKeyringOrCertificateOfAnEarlierWireVersionIsOne", () => {
    const bare = (key: string): string => key.slice("ed25519.".length);
    const cfg = serverConfig();
    const ring = writeDir(cfg, (f) => {
      const file = f["keyring.json"] as { services: Record<string, string> };
      file.services = { ...file.services, "github-tools": bare(file.services["github-tools"]!) };
    });
    const message = (dir: string): string => {
      try {
        loadServerConfig(dir);
      } catch (e) {
        return (e as Error).message;
      }
      return "";
    };
    expect(message(ring)).toBe(`malformed keyring.json in ${ring}: member services holds a value that is not a key text: ${EARLIER}: ${REGENERATE}`);
    const cert = writeDir(cfg, (f) => {
      f["reply-cert.json"] = JSON.stringify({ ...cfg.replyCert, key: bare(cfg.replyCert.key) });
    });
    expect(message(cert)).toBe(`${cert}/reply-cert.json is not a reply certificate: member key is not a key text: ${EARLIER}: ${REGENERATE}`);
    for (const m of [message(ring), message(cert)]) {
      for (const key of [cfg.keyring["github-tools"]!, cfg.replyCert.key]) expect(m).not.toContain(bare(key));
    }
  });
  it("loadServerConfigRefusesAReplyCertificateThatDoesNotCertifyTheEntryKey", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const later = Date.now() + DAY_MS;
    const forged: Record<string, [unknown, string]> = {
      expired: [signReplyCert(cfg.policyPublicKey, "mcp-entry", cfg.keyring["mcp-entry"]!, Date.now() - 1, policyPrivateKey), "replyCert expired at"],
      "for github-tools": [signReplyCert(cfg.policyPublicKey, "github-tools", cfg.keyring["github-tools"]!, later, policyPrivateKey), "replyCert is for github-tools, not the entry mcp-entry"],
      "for another key": [signReplyCert(cfg.policyPublicKey, "mcp-entry", cfg.keyring["github-tools"]!, later, policyPrivateKey), "replyCert names a key other than the entry's keyring key"],
      "signed by another policy key": [
        signReplyCert(cfg.policyPublicKey, "mcp-entry", cfg.keyring["mcp-entry"]!, later, generateKeyPair().privateKey),
        "replyCert is not signed by policyPublicKey",
      ],
      "naming another policy key": [
        (() => {
          const other = generateKeyPair();
          return signReplyCert(other.publicKey, "mcp-entry", cfg.keyring["mcp-entry"]!, later, other.privateKey);
        })(),
        "replyCert is not signed by policyPublicKey",
      ],
    };
    for (const [name, [cert, why]] of Object.entries(forged)) {
      const dir = writeDir(cfg, (f) => {
        f["reply-cert.json"] = cert;
      });
      // the SDK's start-up check refuses it; the demo passes the refusal on with where it loaded from and the fix
      expect(() => loadServerConfig(dir), name).toThrow(`server policy refused: ${why}`);
      expect(() => loadServerConfig(dir), name).toThrow(`(loaded from ${dir}): ${REGENERATE}`);
    }
  });
  it("aLoadedConfigsReplyVerifiesUnderTheEntryKeyNotThePolicyKey", () => {
    const cfg = loadServerConfig(writeDir(serverConfig()));
    const srv = new McpServerSession(cfg, RULES, extensionSettings(["influence"]), Date.now);
    const client = makeClient();
    const req = client.request();
    const reply = readSessionReply(srv.openSession(sessionParams(req)).reply);
    expect(verifySessionReply(reply, req, cfg.policyPublicKey, "mcp-entry", Date.now())).toBe(true);
    expect(verifySessionReply(reply, req, cfg.policyPublicKey, "mcp-entry", cfg.replyCert.notAfter + 1)).toBe(false);
  });
  it("loadServerConfigPinsTheClientPolicyKey", () => {
    const cfg = serverConfig();
    const dir = writeDir(cfg);
    writeFileSync(join(dir, "client-policy.pub"), `  ${CLIENT_POLICY.publicKey}\n\n`);
    expect(loadServerConfig(dir).pinnedClientKeys).toEqual([CLIENT_POLICY.publicKey]);
  });
  it("loadServerConfigNamesTheFixWhenTheClientPinIsMissing", () => {
    const dir = writeDir(serverConfig(), (f) => {
      delete f["client-policy.pub"];
    });
    expect(() => loadServerConfig(dir)).toThrow(`${dir}/client-policy.pub is missing: regenerate the demo keys with npm run setup-demo -- --force`);
  });
  it("loadServerConfigRejectsAClientPinThatHoldsNoKeyText", () => {
    // a version 4 pin among them: it names no suite, and the message says to make new keys
    for (const text of ["", "  \n", "not-a-key", version4(CLIENT_POLICY.publicKey), `${version4(CLIENT_POLICY.publicKey)}\n`]) {
      const dir = writeDir(serverConfig());
      writeFileSync(join(dir, "client-policy.pub"), text);
      expect(() => loadServerConfig(dir), JSON.stringify(text)).toThrow(`${dir}/client-policy.pub is ${NOT_KEY_TEXT}: ${REGENERATE}`);
    }
  });
  it("loadServerConfigRefusesToStartOverAPinTheSdkCannotUse", () => {
    // each is a key text, so the pin reads; none is a public key of a suite this SDK implements (isUsablePublicKey).
    // The SDK would open every session unsafe under such a pin; this server has one client and does not start.
    const short = `ed25519.${encode(decode(version4(CLIENT_POLICY.publicKey)).slice(0, 43))}`;
    for (const text of ["mldsa44.AAAA", `mldsa44.${version4(CLIENT_POLICY.publicKey)}`, "ed25519.AAAA", short, generateKeyPair().privateKey]) {
      const dir = writeDir(serverConfig());
      writeFileSync(join(dir, "client-policy.pub"), text + "\n");
      let message = "";
      try {
        loadServerConfig(dir);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message, text.slice(0, 12)).toBe(`${dir}/client-policy.pub is not a public key this server can use: ${REGENERATE}`);
      // the message names the file and never quotes what it holds
      expect(message).not.toContain(text.slice(text.indexOf(".") + 1));
    }
  });
  it("loadServerConfigRejectsMalformedProof", () => {
    const cfg = serverConfig();
    const dir = writeDir(cfg, (f) => {
      f["proofs-mcp-entry.json"] = bundleOf(cfg, { leafSalt: 1 });
    });
    expect(() => loadServerConfig(dir)).toThrow(`malformed proofs-mcp-entry.json in ${dir}: `);
  });
  it("loadServerConfigRejectsProofForOtherRoute", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const other = buildPolicy([["mcp-entry", "elsewhere"]], 8, policyPrivateKey, NOT_AFTER);
    const dir = writeDir(cfg, (f) => {
      f["proofs-mcp-entry.json"] = bundleOf(cfg, other.bundles["mcp-entry"]!.proofs["mcp-entry/elsewhere"]);
    });
    expect(() => loadServerConfig(dir)).toThrow(/route proof/);
  });
  it("loadServerConfigNamesTheRouteWhenItsProofDoesNotVerify", () => {
    const message = `server policy refused: the route proof for mcp-entry/github-tools does not prove against the root (loaded from DIR): ${REGENERATE}`;
    const cfg = serverConfig();
    const p = cfg.routeProof;
    const flipped = (p.leafSalt[0] === "A" ? "B" : "A") + p.leafSalt.slice(1);
    const wrongProof = writeDir(cfg, (f) => {
      f["proofs-mcp-entry.json"] = bundleOf(cfg, { ...p, leafSalt: flipped });
    });
    expect(() => loadServerConfig(wrongProof)).toThrow(message.replace("DIR", wrongProof));
    const wrongRoot = writeDir(cfg, (f) => {
      f["proofs-mcp-entry.json"] = bundleOf(cfg, { ...p, rootId: "vother" });
    });
    expect(() => loadServerConfig(wrongRoot)).toThrow(message.replace("DIR", wrongRoot));
  });
  it("loadServerConfigRejectsRootNotSignedByPolicyKey", () => {
    const cfg = serverConfig();
    const forged = signRoot(decode(cfg.signedRoot.root), cfg.signedRoot.rootId, generateKeyPair().privateKey, NOT_AFTER);
    const dir = writeDir(cfg, (f) => {
      f["root.json"] = forged;
    });
    expect(() => loadServerConfig(dir)).toThrow(`server policy refused: the root is not signed by policyPublicKey (loaded from ${dir}): ${REGENERATE}`);
  });
  it("loadServerConfigRejectsMismatchedSigningKeys", () => {
    const entry = writeDir(serverConfig(), (f) => {
      f["mcp-entry.key"] = generateKeyPair().privateKey;
    });
    expect(() => loadServerConfig(entry)).toThrow(`server policy refused: signingKeys[mcp-entry] is not the entry's keyring key (loaded from ${entry}): ${REGENERATE}`);
    const tools = writeDir(serverConfig(), (f) => {
      f["github-tools.key"] = generateKeyPair().privateKey;
    });
    expect(() => loadServerConfig(tools)).toThrow(`server policy refused: signingKeys[github-tools] is not the tools hop's keyring key (loaded from ${tools}): ${REGENERATE}`);
  });
  it("loadServerConfigRejectsMissingKeyringEntry", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const { "github-tools": _gone, ...services } = cfg.keyring;
    const dir = writeDir(cfg, (f) => {
      f["keyring.json"] = signKeyring(services, cfg.policyPublicKey, policyPrivateKey, NOT_AFTER);
    });
    expect(() => loadServerConfig(dir)).toThrow(`server policy refused: the keyring has no key for the tools hop github-tools (loaded from ${dir}): ${REGENERATE}`);
  });
  it("loadServerConfigRejectsAKeyFileThatHoldsNoKeyText", () => {
    const cfg = serverConfig();
    for (const text of ["not-a-key", version4(cfg.signingKeys["mcp-entry"]!)]) {
      const dir = writeDir(cfg, (f) => {
        f["mcp-entry.key"] = text;
      });
      let message = "";
      try {
        loadServerConfig(dir);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message).toBe(`${dir}/mcp-entry.key is ${NOT_KEY_TEXT}: ${REGENERATE}`);
      expect(message).not.toContain(text);
    }
  });
  it("loadServerConfigRejectsAPrivateKeyTheSdkCannotUse", () => {
    // a key text, so the file reads; the SDK's start-up check of the server's own keys refuses it, saying why
    const cfg = serverConfig();
    const cases: [string, string][] = [
      ["mldsa44.AAAA", "the private key is in a signature suite this SDK does not implement"],
      [cfg.keyring["mcp-entry"]!, "the private key is not an ed25519 private key"],
    ];
    for (const [text, why] of cases) {
      const dir = writeDir(cfg, (f) => {
        f["mcp-entry.key"] = text;
      });
      expect(() => loadServerConfig(dir)).toThrow(`server policy refused: signingKeys[mcp-entry] cannot be used: ${why} (loaded from ${dir}): ${REGENERATE}`);
    }
  });
  it("loadServerConfigKeyringProtoKeyIsOrdinary", () => {
    const { cfg, policyPrivateKey } = serverSetup();
    const dir = writeDir(cfg);
    const path = join(dir, "keyring.json");
    const services = JSON.parse(JSON.stringify(cfg.keyring).replace("{", '{"__proto__":"mldsa44.AAAA",')) as Record<string, string>;
    const ring = signKeyring(services, cfg.policyPublicKey, policyPrivateKey, NOT_AFTER);
    writeFileSync(path, JSON.stringify({ services: ring.services, policy: ring.policy, sig: ring.sig, notAfter: ring.notAfter }));
    const loaded = loadServerConfig(dir);
    expect(Object.hasOwn(loaded.keyring, "__proto__")).toBe(true);
    expect(loaded.keyring["__proto__"]).toBe("mldsa44.AAAA");
  });
});
