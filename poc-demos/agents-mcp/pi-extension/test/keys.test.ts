// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { canonicalize, encode, generateKeyPair, sign, signKeyring, signRoot, utf8, verifyKeyring, verifyProof, decode, WARN_WITHIN_MS } from "@paztport/core";
import { loadClientMaterial, readPin } from "../src/keys.ts";

const SETUP = join(import.meta.dirname, "../../scripts/setup-demo.ts");
const REGENERATE = "regenerate the demo keys with npm run setup-demo -- --force";
/** The SDK's refusal of a key file or pin that holds no key text (keyTextOf). */
const NOT_KEY_TEXT = "not a key text (<suite>.<base64url>): a key that names no signature suite was written for an earlier wire version, so make new keys";
/** A key as protocol version 4 wrote it: the base64url alone, naming no suite. */
const version4 = (key: string): string => key.slice("ed25519.".length);
const tmp = mkdtempSync(join(tmpdir(), "paztport-keys-"));
afterAll(() => rmSync(tmp, { recursive: true, force: true }));

let client: string;
let n = 0;
beforeAll(() => {
  const out = join(tmp, "demo");
  const r = spawnSync(process.execPath, [SETUP, "--out", out], { encoding: "utf8" });
  expect(r.status, r.stderr).toBe(0);
  client = join(out, "client");
});

/** A fresh copy of the client directory to corrupt. */
function copy(): string {
  const dir = join(tmp, `copy${n++}`);
  cpSync(client, dir, { recursive: true });
  return dir;
}

const json = (path: string) => JSON.parse(readFileSync(path, "utf8")) as Record<string, any>;

describe("loadClientMaterial", () => {
  it("loadsSetupDemoOutput", () => {
    const m = loadClientMaterial(client);
    const ring = json(join(client, "keyring.json"));
    expect(m.sessionKey).toBe(readFileSync(join(client, "session.key"), "utf8").trim());
    expect(m.piKey).toBe(readFileSync(join(client, "pi.key"), "utf8").trim());
    expect(m.policyPublicKey).toBe(ring.policy);
    expect(m.keyring).toEqual(ring.services);
    // the root whole, its notAfter included, and the keyring's window beside its signature
    expect(m.signedRoot).toEqual(json(join(client, "root.json")));
    expect(m.signedRoot.notAfter).toEqual(expect.any(Number));
    expect(m.keyringNotAfter).toBe(ring.notAfter);
    expect(m.keyringNotAfter).toEqual(expect.any(Number));
    const routes = Object.keys(m.proofs);
    expect(routes).toContain("session/pi/mcp:github.list_issues");
    expect(routes).toHaveLength(9);
    const route = "session/pi/mcp:github.create_pull_request";
    expect(verifyProof(m.proofs[route]!, route, decode(m.signedRoot.root))).toBe(true);
    // least privilege: the root is checked with the policy public key alone, and setup-demo does not
    // leave the client policy private key behind
    expect(existsSync(join(client, "policy.key"))).toBe(false);
    expect(Object.keys(m).sort()).toEqual(["keyring", "keyringNotAfter", "keyringSig", "piKey", "policyPublicKey", "proofs", "sessionKey", "signedRoot"]);
  });

  it("carriesTheKeyringSignature", () => {
    const m = loadClientMaterial(client);
    expect(m.keyringSig).toBe(json(join(client, "keyring.json")).sig);
    expect(verifyKeyring({ policy: m.policyPublicKey, services: m.keyring, sig: m.keyringSig, notAfter: m.keyringNotAfter! }, m.policyPublicKey)).toBe(true);
  });

  it("aKeyringOrRootWindowThatDoesNotVerifyIsRejected", () => {
    const ringDir = copy();
    const ring = json(join(ringDir, "keyring.json"));
    writeFileSync(join(ringDir, "keyring.json"), JSON.stringify({ ...ring, notAfter: ring.notAfter + 1 }));
    expect(() => loadClientMaterial(ringDir)).toThrow("keyring.json is not signed by its policy key");
    const rootDir = copy();
    const root = json(join(rootDir, "root.json"));
    writeFileSync(join(rootDir, "root.json"), JSON.stringify({ ...root, notAfter: root.notAfter + 1 }));
    expect(() => loadClientMaterial(rootDir)).toThrow("root.json is not signed by the keyring.json policy key");
  });

  it.each([1.5, -1, 2 ** 53, "x", null, true])("aWindowThatIsNotAnIntegerIsRefused %j", (bad) => {
    const ringDir = copy();
    writeFileSync(join(ringDir, "keyring.json"), JSON.stringify({ ...json(join(ringDir, "keyring.json")), notAfter: bad }));
    expect(() => loadClientMaterial(ringDir)).toThrow(`malformed keyring.json in ${ringDir}`);
    const rootDir = copy();
    writeFileSync(join(rootDir, "root.json"), JSON.stringify({ ...json(join(rootDir, "root.json")), notAfter: bad }));
    expect(() => loadClientMaterial(rootDir)).toThrow(`malformed root.json in ${rootDir}`);
    expect(() => loadClientMaterial(rootDir)).toThrow("npm run setup-demo -- --force");
  });

  /**
   * Signs the client keyring, root.json and local-tools/root.json again under a fresh policy key, each with the given
   * window (or, for "none", with no window and signed over its other fields alone), the rest until 2100; returns the
   * copy's directory.
   */
  function resigned(w: { ring?: number | "none"; root?: number | "none"; localRoot?: number | "none" }): string {
    const dir = copy();
    const policy = generateKeyPair();
    const ring = json(join(dir, "keyring.json"));
    const ringAt = w.ring ?? FAR;
    const windowless = { services: ring.services, policy: policy.publicKey };
    const ringSig = () => encode(sign(policy.privateKey, "paztport-keyring\n", utf8(canonicalize(windowless))));
    writeFileSync(join(dir, "keyring.json"), JSON.stringify(ringAt === "none" ? { ...windowless, sig: ringSig() } : signKeyring(ring.services, policy.publicKey, policy.privateKey, ringAt)));
    for (const [path, at] of [["root.json", w.root], ["local-tools/root.json", w.localRoot]] as const) {
      const root = json(join(dir, path));
      const rootAt = at ?? FAR;
      const unwindowed = () => ({ rootId: root.rootId, root: root.root, sig: encode(sign(policy.privateKey, "paztport-root\n", utf8(canonicalize({ root: root.root, rootId: root.rootId })))) });
      writeFileSync(join(dir, path), JSON.stringify(rootAt === "none" ? unwindowed() : signRoot(decode(root.root), root.rootId, policy.privateKey, rootAt)));
    }
    return dir;
  }
  const FIX = "npm run setup-demo -- --force";
  const FAR = 4_102_444_800_000;
  const T = 1_800_000_000_000;
  /** loadClientMaterial at `now`, with its warnings collected. */
  const load = (dir: string, policyDir: string, now: number) => {
    const warnings: string[] = [];
    loadClientMaterial(dir, policyDir, now, (m) => warnings.push(m));
    return warnings;
  };

  it("clientRefusesMaterialWithoutAWindowAsMalformed", () => {
    // a keyring or root with no notAfter is refused at startup as one whose window is not an integer is, with the fix
    const ring = resigned({ ring: "none" });
    expect(() => loadClientMaterial(ring)).toThrow(`malformed keyring.json in ${ring}: no member notAfter: regenerate`);
    expect(() => loadClientMaterial(ring)).toThrow(FIX);
    const root = resigned({ root: "none" });
    expect(() => loadClientMaterial(root)).toThrow(`malformed root.json in ${root}: no member notAfter: regenerate`);
    expect(() => loadClientMaterial(root)).toThrow(FIX);
    const local = resigned({ localRoot: "none" });
    expect(() => loadClientMaterial(local)).not.toThrow();
    const localTools = join(local, "local-tools");
    expect(() => loadClientMaterial(local, localTools)).toThrow(
      `malformed root.json in ${localTools}: no member notAfter: regenerate`,
    );
  });

  it("clientRefusesExpiredOwnRoot", () => {
    const dir = resigned({ root: T });
    // at notAfter it still counts; one ms after it does not
    expect(load(dir, dir, T - WARN_WITHIN_MS - 1)).toEqual([]);
    expect(() => load(dir, dir, T)).not.toThrow();
    expect(() => load(dir, dir, T + 1)).toThrow(`${join(dir, "root.json")} expired at ${T} (${new Date(T).toISOString()}): regenerate`);
    expect(() => load(dir, dir, T + 1)).toThrow(FIX);
  });

  it("clientRefusesExpiredLocalToolsRoot", () => {
    const dir = resigned({ localRoot: T });
    const lt = join(dir, "local-tools");
    expect(() => load(dir, lt, T)).not.toThrow();
    expect(() => load(dir, lt, T + 1)).toThrow(`${join(lt, "root.json")} expired at ${T}`);
    // the client root beside it is not the one this run uses
    expect(() => load(dir, dir, T + 1)).not.toThrow();
  });

  it("clientRefusesExpiredKeyring", () => {
    const dir = resigned({ ring: T });
    expect(() => load(dir, dir, T)).not.toThrow();
    expect(() => load(dir, dir, T + 1)).toThrow(`${join(dir, "keyring.json")} expired at ${T}`);
    expect(() => load(dir, join(dir, "local-tools"), T + 1)).toThrow(FIX);
  });

  it("nearExpiryWarnsNamingTheFileAndWindow", () => {
    const dir = resigned({ ring: T, root: T + 1000, localRoot: T + 2000 });
    expect(load(dir, dir, T - WARN_WITHIN_MS - 1)).toEqual([]);
    expect(load(dir, dir, T - WARN_WITHIN_MS)).toEqual([
      `paztport: ${join(dir, "keyring.json")} expires soon (notAfter ${T} (${new Date(T).toISOString()})); regenerate the demo keys with ${FIX}`,
    ]);
    expect(load(dir, join(dir, "local-tools"), T + 2000 - WARN_WITHIN_MS)).toEqual([
      expect.stringContaining(`${join(dir, "keyring.json")} expires soon`),
      expect.stringContaining(`${join(dir, "local-tools/root.json")} expires soon (notAfter ${T + 2000}`),
    ]);
  });

  it("messagesNamingAWindowNeverThrow", () => {
    // past Date's range a window is named by its integer alone
    const big = 8_900_000_000_000_000;
    const dir = resigned({ root: big });
    expect(() => load(dir, dir, big + 1)).toThrow(`${join(dir, "root.json")} expired at ${big}: regenerate`);
    const top = Number.MAX_SAFE_INTEGER;
    const max = resigned({ ring: top, root: top });
    expect(load(max, max, top)).toEqual([expect.stringContaining(`expires soon (notAfter ${top})`), expect.stringContaining(`expires soon (notAfter ${top})`)]);
  });

  it("aKeyringWithAByteOrderMarkIsMalformed", () => {
    const dir = copy();
    const file = join(dir, "keyring.json");
    writeFileSync(file, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), readFileSync(file)]));
    expect(() => loadClientMaterial(dir)).toThrow(`malformed keyring.json in ${dir}`);
    expect(() => loadClientMaterial(dir)).toThrow(FIX);
  });

  it("aRootWithAFractionalNotAfterIsMalformed", () => {
    const dir = copy();
    const file = join(dir, "root.json");
    const text = readFileSync(file, "utf8").replace(/("notAfter": ?)(\d+)/, "$1$2.0");
    expect(text).toMatch(/"notAfter": ?\d+\.0/);
    writeFileSync(file, text);
    expect(() => loadClientMaterial(dir)).toThrow(`malformed root.json in ${dir}`);
    expect(() => loadClientMaterial(dir)).toThrow(FIX);
  });

  it("anUnsignedKeyringNamesTheFix", () => {
    // a keyring.json with no sig
    const dir = copy();
    const { sig: _sig, ...ring } = json(join(dir, "keyring.json"));
    writeFileSync(join(dir, "keyring.json"), JSON.stringify(ring));
    expect(() => loadClientMaterial(dir)).toThrow("npm run setup-demo -- --force");
  });

  it("aKeyringSignatureThatFailsIsRejectedAndNamesTheFix", () => {
    const dir = copy();
    const ring = json(join(dir, "keyring.json"));
    ring.services.extra = generateKeyPair().publicKey;
    writeFileSync(join(dir, "keyring.json"), JSON.stringify(ring));
    expect(() => loadClientMaterial(dir)).toThrow("keyring.json is not signed by its policy key");
    expect(() => loadClientMaterial(dir)).toThrow("npm run setup-demo -- --force");
  });

  it.each([7, null, {}])("aNonStringKeyringSignatureNamesTheFix %j", (sig) => {
    const dir = copy();
    const ring = json(join(dir, "keyring.json"));
    writeFileSync(join(dir, "keyring.json"), JSON.stringify({ ...ring, sig }));
    expect(() => loadClientMaterial(dir)).toThrow(`malformed keyring.json in ${dir}: member sig is not a string`);
    expect(() => loadClientMaterial(dir)).toThrow("npm run setup-demo -- --force");
  });

  it("loadsSignedLocalRules", () => {
    const m = loadClientMaterial(client, join(client, "local-tools"));
    expect(m.rules).toEqual({
      v: 1,
      folders: [
        { path: ".", access: ["read"] },
        { path: "website", access: ["read", "write"], label: "public", destination: "public" },
        { path: "notes", access: ["read", "write"], destination: "private" },
      ],
      programs: ["cat", "head", "tail", "wc", "grep", "ls", "diff", "pwd", "echo", "cut", "tr", "basename", "dirname", "test", "true", "false", "mkdir", "touch", "cp", "mv"],
    });
    expect(loadClientMaterial(client).rules).toBeUndefined();
  });

  it("editedRulesRejected", () => {
    const dir = copy();
    const lt = join(dir, "local-tools");
    const rules = json(join(lt, "rules.json"));
    rules.folders[1].label = "private";
    writeFileSync(join(lt, "rules.json"), JSON.stringify(rules));
    expect(() => loadClientMaterial(dir, lt)).toThrow(/not covered by the signed client root/);
  });

  it("mismatchedKeyRejected", () => {
    for (const name of ["session", "pi"]) {
      const dir = copy();
      writeFileSync(join(dir, `${name}.key`), generateKeyPair().privateKey + "\n");
      expect(() => loadClientMaterial(dir), name).toThrow(new RegExp(`${name}\\.key`));
    }
  });

  it("aPrivateKeyFromAnEarlierWireVersionIsRefusedNamingTheFileAndTheFix", () => {
    for (const name of ["session.key", "pi.key"]) {
      const dir = copy();
      const key = readFileSync(join(dir, name), "utf8").trim();
      writeFileSync(join(dir, name), version4(key) + "\n");
      let message = "";
      try {
        loadClientMaterial(dir);
      } catch (e) {
        message = (e as Error).message;
      }
      expect(message, name).toBe(`${name} in ${dir} is ${NOT_KEY_TEXT}: ${REGENERATE}`);
      // the key is never quoted, with or without its suite
      expect(message).not.toContain(version4(key));
    }
  });

  it("aPrivateKeyTheSdkCannotSignWithIsRefusedNamingTheFile", () => {
    // each is a key text, so the file reads; privateKeyProblem says why the SDK cannot sign with it
    const ring = json(join(client, "keyring.json"));
    const cases: [string, string][] = [
      ["mldsa44.AAAA", "the private key is in a signature suite this SDK does not implement"],
      ["ed25519.AAAA", "the private key is not an ed25519 private key"],
      [ring.services.pi, "the private key is not an ed25519 private key"],
    ];
    for (const name of ["session.key", "pi.key"]) {
      for (const [text, why] of cases) {
        const dir = copy();
        writeFileSync(join(dir, name), text + "\n");
        expect(() => loadClientMaterial(dir), `${name} ${text.slice(0, 12)}`).toThrow(`${name} in ${dir} cannot be used: ${why}: ${REGENERATE}`);
      }
    }
  });

  it("aKeyringFromAnEarlierWireVersionIsRefusedNamingTheFileAndTheFix", () => {
    const dir = copy();
    const ring = json(join(dir, "keyring.json"));
    ring.services.pi = version4(ring.services.pi);
    writeFileSync(join(dir, "keyring.json"), JSON.stringify(ring));
    let message = "";
    try {
      loadClientMaterial(dir);
    } catch (e) {
      message = (e as Error).message;
    }
    // the SDK's keyring reader's own refusal, whole, then what most often causes it, and no key
    expect(message).toBe(
      `malformed keyring.json in ${dir}: member services holds a value that is not a key text: ` +
        `a key that names no signature suite was written for an earlier wire version, so make new keys: ${REGENERATE}`,
    );
    expect(message).not.toContain(ring.services.pi);
    // a keyring refused for another reason is not blamed on the wire version
    const other = copy();
    const unsigned = json(join(other, "keyring.json"));
    delete unsigned.sig;
    writeFileSync(join(other, "keyring.json"), JSON.stringify(unsigned));
    expect(() => loadClientMaterial(other)).toThrow(`malformed keyring.json in ${other}: no member sig: ${REGENERATE}`);
  });

  it("tamperedRootRejected", () => {
    const dir = copy();
    const root = json(join(dir, "root.json"));
    root.root = root.root.slice(0, -2) + (root.root.endsWith("AA") ? "BB" : "AA");
    writeFileSync(join(dir, "root.json"), JSON.stringify(root));
    expect(() => loadClientMaterial(dir)).toThrow(/root\.json/);
  });

  it("badProofRejected", () => {
    const dir = copy();
    const bundle = json(join(dir, "proofs-pi.json"));
    bundle.proofs["session/pi/mcp:github.list_issues"].siblings = "nope";
    writeFileSync(join(dir, "proofs-pi.json"), JSON.stringify(bundle));
    expect(() => loadClientMaterial(dir)).toThrow(`malformed proofs-pi.json in ${dir}`);
  });

  it("missingFileNamed", () => {
    const dir = copy();
    rmSync(join(dir, "pi.key"));
    expect(() => loadClientMaterial(dir)).toThrow(/pi\.key/);
  });

  it("keyringMissingEntryRejected", () => {
    const dir = copy();
    const ring = json(join(dir, "keyring.json"));
    delete ring.services.pi;
    writeFileSync(join(dir, "keyring.json"), JSON.stringify(ring));
    expect(() => loadClientMaterial(dir)).toThrow(/keyring\.json.*pi/);
  });
});

describe("readPin", () => {
  /** What readPin throws for the file at `p`, or "" when it does not throw. */
  const refusal = (p: string): string => {
    try {
      readPin(p);
      return "";
    } catch (e) {
      return (e as Error).message;
    }
  };
  it("pinRead", () => {
    const pin = readPin(join(client, "server-policy.pub"));
    expect(pin).toBe(json(join(tmp, "demo/server/keyring.json")).policy);
    const p = join(tmp, "pin.pub");
    writeFileSync(p, `  ${pin}\n\n`);
    expect(readPin(p)).toBe(pin);
  });
  it("trims exactly the space, tab, line feed and carriage return", () => {
    const pin = readPin(join(client, "server-policy.pub"))!;
    const p = join(tmp, "pin-ws.pub");
    writeFileSync(p, ` \t\r\n${pin}\n\r\t `);
    expect(readPin(p)).toBe(pin);
    // any other character stays in the text, which is then no key text
    for (const c of ["\u00a0", "\u000b", "\u000c", "\u0085", "\ufeff", "\u3000"]) {
      writeFileSync(p, `${c}${pin}${c}`);
      expect(refusal(p), c.codePointAt(0)!.toString(16)).toBe(`pin file ${p} is ${NOT_KEY_TEXT}: ${REGENERATE}`);
    }
  });
  it("aMissingOrEmptyPinIsNoPinAndNoError", () => {
    // no attested session opens without a pin (PIN_MISSING); that is not a start-up error
    const p = join(tmp, "pin-empty.pub");
    for (const text of ["", "\n", " \t\r\n"]) {
      writeFileSync(p, text);
      expect(readPin(p), JSON.stringify(text)).toBeNull();
    }
    expect(readPin(join(tmp, "no-such-pin.pub"))).toBeNull();
    expect(readPin(join(tmp, "no-such-dir", "pin.pub"))).toBeNull();
    // a pin path that cannot be read for another reason is not a missing pin
    expect(refusal(tmp)).toMatch(/^cannot read pin file /);
  });
  it("aPinThatHoldsNoKeyTextIsRefusedNamingTheFileAndTheFixWithoutQuotingIt", () => {
    const pin = readPin(join(client, "server-policy.pub"))!;
    const p = join(tmp, "pin-old.pub");
    // not a key at all, and the pin as protocol version 4 wrote it: the base64url alone, naming no suite
    for (const text of ["abc", version4(pin)]) {
      writeFileSync(p, text + "\n");
      const message = refusal(p);
      expect(message, JSON.stringify(text.slice(0, 6))).toBe(`pin file ${p} is ${NOT_KEY_TEXT}: ${REGENERATE}`);
      if (text.length > 3) expect(message).not.toContain(text);
    }
  });
  it("aPinTheSdkCannotUseIsRefusedNamingTheFileAndTheFixWithoutQuotingIt", () => {
    // each is a key text, so the file reads; none is a public key of a suite this SDK implements, so nothing would
    // verify under it. A private key put in the pin file by mistake is one of them.
    const pin = readPin(join(client, "server-policy.pub"))!;
    const p = join(tmp, "pin-unusable.pub");
    const privateKey = generateKeyPair().privateKey;
    for (const text of ["mldsa44.AAAA", `mldsa44.${version4(pin)}`, "ed25519.AAAA", privateKey, readFileSync(join(client, "pi.key"), "utf8").trim()]) {
      writeFileSync(p, text + "\n");
      const message = refusal(p);
      expect(message, text.slice(0, 12)).toBe(`pin file ${p} is not a public key this client can use: ${REGENERATE}`);
      expect(message).not.toContain(text.slice(text.indexOf(".") + 1));
    }
  });
});
