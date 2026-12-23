// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  canonicalize, decode, encode, isCurrent, printFile, readFile, readKeyringFile, readLocalRulesFile,
  generateKeyPair, isKeyText, isUsablePublicKey, keyPairMatches, readProofBundleFile, readReplyCertFile, readRootFile,
  renewKeyring, signRenewedRoot, rulesHash, rulesRoute, suiteOf, utf8, verifyKeyring, verifyProof,
  verifyReplyCert, verifyRoot,
} from "@paztport/core";
import type { MerkleProof, SignedKeyring } from "@paztport/core";
import { rawSign } from "../../core/test/helpers/raw-sign.ts";
import { readKey } from "../src/files.ts";

const here = dirname(fileURLToPath(import.meta.url));
const keygen = resolve(here, "../src/keygen.ts");
const policy = resolve(here, "../src/policy.ts");

function run(script: string, args: string[]) {
  return spawnSync(process.execPath, [script, ...args], { encoding: "utf8" });
}

/** The repo root: the nearest folder above this test that holds both the SDK and the demo trees. */
function repoRoot(): string {
  for (let d = here; ; d = dirname(d)) {
    if (existsSync(join(d, "poc-sdks")) && existsSync(join(d, "poc-demos"))) return d;
    if (dirname(d) === d) throw new Error(`no repo root above ${here}`);
  }
}

const DAY_MS = 86_400_000;

const ringAt = (path: string) => readKeyringFile(readFileSync(path));
const rootAt = (path: string) => readRootFile(readFileSync(path));
const certAt = (path: string) => readReplyCertFile(readFileSync(path));
const bundleAt = (path: string) => readProofBundleFile(readFileSync(path));
const fileAt = (path: string) => readFile(readFileSync(path)) as Record<string, unknown>;

function tmp(): string {
  return mkdtempSync(join(tmpdir(), "paztport-cli-"));
}

describe("policy-tool CLIs", () => {
  it("keygenWritesKeysAndKeyring", () => {
    const out = tmp();
    const r = run(keygen, ["--out", out, "--services", "a,b,c"]);
    expect(r.status).toBe(0);
    const ring = ringAt(join(out, "keyring.json"));
    expect(Object.keys(ring.services)).toEqual(["a", "b", "c"]);
    // every key is written as its key text, in the suite ed25519, and each private key is its public key's
    for (const [name, pub] of [...Object.entries(ring.services), ["policy", ring.policy]] as const) {
      const priv = readKey(join(out, `${name}.key`));
      expect([suiteOf(pub), suiteOf(priv), isUsablePublicKey(pub)], name).toEqual(["ed25519", "ed25519", true]);
      expect(readFileSync(join(out, `${name}.key`), "utf8").startsWith("ed25519.MC4CAQAwBQYDK2VwBCIEI"), name).toBe(true);
      expect(keyPairMatches(priv, pub), name).toBe(true);
    }
  });

  it("policyRefusesAKeyFileFromAnEarlierWireVersionNamingItAndNeverQuotingIt", () => {
    const { keys, policyArgs } = certWorld();
    const keyFile = join(keys, "policy.key");
    const keyText = readKey(keyFile);
    // the key as version 4 wrote it: the same bytes, with no suite
    const bare = keyText.slice("ed25519.".length);
    writeFileSync(keyFile, bare + "\n");
    const out = tmp();
    const r = run(policy, policyArgs(out, "--keyring", join(keys, "keyring.json")));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(keyFile);
    expect(r.stderr).toContain("earlier wire version");
    expect(r.stderr).toContain("make new keys");
    for (const needle of ["MC4CAQAw", bare, keyText]) expect(r.stdout + r.stderr).not.toContain(needle);
    expect(readdirSync(out)).toEqual([]);
  });

  it("policyRefusesAKeyringFromAnEarlierWireVersionAndSaysToMakeNewKeys", () => {
    const { keys, policyArgs } = certWorld();
    const ring = ringAt(join(keys, "keyring.json"));
    // the keyring as version 4 wrote it: each key with no suite
    const bare = (key: string) => key.slice("ed25519.".length);
    const services = Object.fromEntries(Object.entries(ring.services).map(([svc, key]) => [svc, bare(key)]));
    const path = join(tmp(), "keyring.json");
    writeFileSync(path, JSON.stringify({ ...ring, services, policy: bare(ring.policy) }));
    const out = tmp();
    const r = run(policy, policyArgs(out, "--keyring", path));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`${path} is not a keyring: member services holds a value that is not a key text`);
    expect(r.stderr).toContain("make new keys");
    for (const needle of ["MCow", bare(ring.policy), ring.policy]) expect(r.stdout + r.stderr).not.toContain(needle);
    expect(readdirSync(out)).toEqual([]);
  });

  it("policyTellsAMissingKeyringFromOneThatIsNotJsonAndFromOneOfAnEarlierVersion", () => {
    const { policyArgs } = certWorld();
    const out = tmp();
    const missing = join(tmp(), "keyring.json");
    const absent = run(policy, policyArgs(out, "--keyring", missing));
    expect(absent.status).toBe(2);
    expect(absent.stderr).toContain(`${missing} is missing or cannot be read`);
    expect(absent.stderr).not.toContain("make new keys");
    const broken = join(tmp(), "keyring.json");
    writeFileSync(broken, '{"services": ');
    const notJson = run(policy, policyArgs(out, "--keyring", broken));
    expect(notJson.status).toBe(2);
    expect(notJson.stderr).toContain(`${broken} is not a keyring: `);
    expect(notJson.stderr).not.toContain("make new keys");
    expect(readdirSync(out)).toEqual([]);
  });

  it("policyRefusesAPrivateKeyItCannotUseAndNeverQuotesIt", () => {
    const { keys, policyArgs } = certWorld();
    const keyFile = join(keys, "policy.key");
    const keyText = readKey(keyFile);
    const bytes = keyText.slice("ed25519.".length);
    const out = tmp();
    // well formed, and not a key the tool can sign with: the fault is in the key file, which the refusal names,
    // not in the keyring
    for (const [text, why] of [
      [`mldsa44.${bytes}`, "the private key is in a signature suite this SDK does not implement"],
      ["ed25519.AAAA", "the private key is not an ed25519 private key"],
      [ringAt(join(keys, "keyring.json")).policy, "the private key is not an ed25519 private key"],
    ] as const) {
      writeFileSync(keyFile, text);
      const r = run(policy, policyArgs(out, "--keyring", join(keys, "keyring.json")));
      expect(r.status, text).toBe(2);
      expect(r.stderr, text).toContain(`policy: refused: ${keyFile}: ${why}`);
      expect(r.stderr, text).not.toContain("keyring is not signed");
      for (const needle of ["MC4CAQAw", bytes, keyText]) expect(r.stdout + r.stderr, text).not.toContain(needle);
      expect(readdirSync(out), text).toEqual([]);
    }
    // another keyring's real policy key is usable, and is still refused as not this keyring's
    writeFileSync(keyFile, generateKeyPair().privateKey);
    const other = run(policy, policyArgs(out, "--keyring", join(keys, "keyring.json")));
    expect(other.status).toBe(2);
    expect(other.stderr).toContain("keyring is not signed by this policy key");
    expect(readdirSync(out)).toEqual([]);
  });

  it("keygenSignsTheKeyringWithThePolicyKey", () => {
    const out = tmp();
    const before = Date.now();
    expect(run(keygen, ["--out", out, "--services", "a,b"]).status).toBe(0);
    const after = Date.now();
    const ring = ringAt(join(out, "keyring.json"));
    expect(typeof ring.sig).toBe("string");
    // signed with a window, valid for seven days
    expect(Object.keys(fileAt(join(out, "keyring.json")))).toEqual(["notAfter", "policy", "services", "sig"]);
    expect(ring.notAfter).toBeGreaterThanOrEqual(before + 7 * DAY_MS);
    expect(ring.notAfter).toBeLessThanOrEqual(after + 7 * DAY_MS);
    expect(verifyKeyring(ring as SignedKeyring, ring.policy)).toBe(true);
    const { notAfter: _w, ...dropped } = ring;
    expect(verifyKeyring(dropped as SignedKeyring, ring.policy)).toBe(false);
  });

  it("privateKeysAreOwnerOnly", () => {
    if (process.platform === "win32") return;
    const out = tmp();
    for (let i = 0; i < 2; i++) {
      expect(run(keygen, ["--out", out, "--services", "a,b"]).status).toBe(0);
      const keys = readdirSync(out).filter((f) => f.endsWith(".key"));
      expect(keys.sort()).toEqual(["a.key", "b.key", "policy.key"]);
      for (const f of keys) expect(statSync(join(out, f)).mode & 0o077).toBe(0);
    }
    // pre-existing permissive file is tightened on re-run
    chmodSync(join(out, "a.key"), 0o644);
    expect(run(keygen, ["--out", out, "--services", "a,b"]).status).toBe(0);
    expect(statSync(join(out, "a.key")).mode & 0o077).toBe(0);
  });

  it("keygenRejectsBadServiceNames", () => {
    for (const svc of ["a,a", "a/b", "a\\b", "..", ".", "policy", "keyring", "a,,b,policy", "a|b", "pi,a|b"]) {
      const out = tmp();
      const r = run(keygen, ["--out", out, "--services", svc]);
      expect(r.status, svc).toBe(2);
      expect(r.stderr).toContain("Usage");
      expect(readdirSync(out)).toEqual([]);
    }
  });

  it("keygenRejectsCaseInsensitiveDuplicates", () => {
    for (const svc of ["A,a", "Policy", "KEYRING", "orders,Orders"]) {
      const out = tmp();
      const r = run(keygen, ["--out", out, "--services", svc]);
      expect(r.status, svc).toBe(2);
      expect(r.stderr).toContain("Usage");
      expect(readdirSync(out)).toEqual([]);
    }
  });

  it("policyRejectsBadNodeNames", () => {
    const keys = tmp();
    expect(run(keygen, ["--out", keys, "--services", "gateway"]).status).toBe(0);
    for (const node of ['""', '"a/b"', '"a\\\\b"', '"a|b"', '"."', '".."', '"x\\ud800"']) {
      const out = tmp();
      const yamlPath = join(keys, "paths.yaml");
      writeFileSync(yamlPath, `paths:\n  - [gateway, ${node}]\n`);
      const r = run(policy, ["--paths", yamlPath, "--policy-key", join(keys, "policy.key"), "--keyring", join(keys, "keyring.json"), "--out", out]);
      expect(r.status, node).toBe(2);
      expect(r.stderr, node).toContain(`${yamlPath}: route node`);
      expect(readdirSync(out), node).toEqual([]);
    }
  });

  it("policyBuildsRootAndBundles", () => {
    const keys = tmp();
    const out = tmp();
    expect(run(keygen, ["--out", keys, "--services", "gateway,orders,payment,search"]).status).toBe(0);
    const yamlPath = join(keys, "paths.yaml");
    writeFileSync(
      yamlPath,
      "paths:\n  - [gateway, orders, payment]\n  - [gateway, orders]\n  - [gateway, search]\n",
    );
    const before = Date.now();
    const r = run(policy, ["--paths", yamlPath, "--policy-key", join(keys, "policy.key"), "--keyring", join(keys, "keyring.json"), "--out", out]);
    const after = Date.now();
    expect(r.status).toBe(0);
    const ring = ringAt(join(keys, "keyring.json"));
    const root = rootAt(join(out, "root.json"));
    expect(verifyRoot(root, ring.policy)).toBe(true);
    // signed with a window, valid for seven days, and the window is printed
    expect(Object.keys(fileAt(join(out, "root.json")))).toEqual(["notAfter", "root", "rootId", "sig"]);
    expect(root.notAfter).toBeGreaterThanOrEqual(before + 7 * DAY_MS);
    expect(root.notAfter).toBeLessThanOrEqual(after + 7 * DAY_MS);
    expect(r.stdout).toContain(`notAfter ${root.notAfter}`);
    expect(root.rootId).toMatch(/^v[0-9a-f]{12}$/);
    const bundle = bundleAt(join(out, "proofs-orders.json"));
    const proof: MerkleProof | undefined = bundle.proofs["gateway/orders/payment"];
    expect(proof).toBeDefined();
    expect(verifyProof(proof as MerkleProof, "gateway/orders/payment", decode(root.root))).toBe(true);
  });

  it("policyReadsJavaKeyring", (ctx) => {
    // ./run test generates a Java keyring and names it here, so under ./run test this check runs or fails, never skips.
    const named = process.env.PAZTPORT_JAVA_KEYRING;
    const p = named ?? join(repoRoot(), "poc-demos/java-mesh/out/keys/keyring.json");
    if (named === undefined && !existsSync(p)) ctx.skip();
    // Only for the demo's own directory: keys a run on an earlier wire version left there are not this test's fault.
    // A keyring that is named is read whatever it holds, and fails here if it is bad.
    if (named === undefined && staleDemoPin(join(dirname(p), "policy.pub"))) {
      ctx.skip(
        "the keys in poc-demos/java-mesh/out/keys were made for an earlier wire version: remove out/keys/policy.pub and " +
          "out/psp-keys/policy.pub there and run ./run java-mesh to make new ones, or set PAZTPORT_JAVA_KEYRING",
      );
    }
    const ring = ringAt(p);
    expect(typeof ring.policy).toBe("string");
    expect(Object.keys(ring.services).length).toBeGreaterThan(0);
    expect(readFileSync(p, "utf8")).toContain("services");
    // The Java keygen and policy tool always sign the keyring, so it verifies under the policy key it names.
    expect(verifyKeyring(ring as SignedKeyring, ring.policy)).toBe(true);
  });

  /** Whether the demo's policy pin at `pin` is there and is not key text, as one an earlier wire version wrote is not. */
  function staleDemoPin(pin: string): boolean {
    return existsSync(pin) && !isKeyText(readFileSync(pin, "utf8").trim());
  }

  /** Keys for gateway and orders plus a paths.yaml, for the reply certificate cases. */
  function certWorld(): { keys: string; yamlPath: string; policyArgs: (out: string, ...extra: string[]) => string[] } {
    const keys = tmp();
    expect(run(keygen, ["--out", keys, "--services", "gateway,orders"]).status).toBe(0);
    const yamlPath = join(keys, "paths.yaml");
    writeFileSync(yamlPath, "paths:\n  - [gateway, orders]\n");
    const policyArgs = (out: string, ...extra: string[]) => ["--paths", yamlPath, "--policy-key", join(keys, "policy.key"), "--out", out, ...extra];
    return { keys, yamlPath, policyArgs };
  }

  /** A paths.yaml with a `local:` block, for the client chain cases. */
  function localWorld(): { keys: string; args: (out: string, ...extra: string[]) => string[] } {
    const keys = tmp();
    expect(run(keygen, ["--out", keys, "--services", "origin,pi"]).status).toBe(0);
    const yamlPath = join(keys, "paths.yaml");
    writeFileSync(yamlPath, "paths:\n  - [origin, pi, \"mcp:github.list_issues\"]\nlocal:\n  folders:\n    - { path: \".\", access: [read] }\n  programs: []\n");
    return { keys, args: (out, ...extra) => ["--paths", yamlPath, "--policy-key", join(keys, "policy.key"), "--keyring", join(keys, "keyring.json"), "--out", out, ...extra] };
  }

  it("aLocalBlockNeedsTheClientChain", () => {
    const { args } = localWorld();
    const out = tmp();
    const r = run(policy, args(out));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("--client-chain");
    expect(existsSync(join(out, "root.json"))).toBe(false);
  });

  it("theRulesRouteIsPinnedUnderTheClientChain", () => {
    const { args } = localWorld();
    const out = tmp();
    const r = run(policy, args(out, "--client-chain", "origin,pi"));
    expect(r.status, r.stderr).toBe(0);
    const rules = readLocalRulesFile(readFileSync(join(out, "rules.json")));
    const bundle = bundleAt(join(out, "proofs-pi.json"));
    expect(Object.keys(bundle.proofs)).toContain(rulesRoute(["origin", "pi"], rulesHash(rules)));
  });

  it("aClientChainWithAnEmptyNodeIsRefused", () => {
    const { args } = localWorld();
    expect(run(policy, args(tmp(), "--client-chain", "origin,")).status).toBe(2);
  });

  it("policyIssuesAReplyCertForTheKeyringsKey", () => {
    const { keys, policyArgs } = certWorld();
    const out = tmp();
    const before = Date.now();
    const r = run(policy, policyArgs(out, "--reply-cert-svc", "orders", "--keyring", join(keys, "keyring.json"), "--reply-cert-days", "30"));
    const after = Date.now();
    expect(r.status, r.stderr).toBe(0);
    const ring = ringAt(join(keys, "keyring.json"));
    const cert = certAt(join(out, "reply-cert.json"));
    expect(Object.keys(fileAt(join(out, "reply-cert.json")))).toEqual(["key", "notAfter", "policy", "sig", "svc"]);
    expect(verifyReplyCert(cert, ring.policy)).toBe(true);
    expect(cert.svc).toBe("orders");
    expect(cert.key).toBe(ring.services.orders);
    const day = 86_400_000;
    expect(cert.notAfter).toBeGreaterThanOrEqual(before + 30 * day);
    expect(cert.notAfter).toBeLessThanOrEqual(after + 30 * day);
    expect(existsSync(join(out, "root.json"))).toBe(true);
    // Only the service and notAfter are printed, never key material.
    expect(r.stdout).toContain("orders");
    expect(r.stdout).toContain(String(cert.notAfter));
    for (const secret of [ring.policy, ring.services.orders!, cert.sig, readKey(join(keys, "policy.key"))]) {
      expect(r.stdout + r.stderr).not.toContain(secret);
    }
  });

  it("filesAreInTheFileFormat", () => {
    const { keys, policyArgs } = certWorld();
    const out = tmp();
    const r = run(policy, policyArgs(out, "--reply-cert-svc", "orders", "--keyring", join(keys, "keyring.json")));
    expect(r.status, r.stderr).toBe(0);
    const files = [join(keys, "keyring.json"), ...readdirSync(out).map((name) => join(out, name))];
    expect(files.length).toBeGreaterThan(3);
    for (const file of files) {
      const text = readFileSync(file, "utf8");
      expect(text, file).toBe(printFile(readFile(readFileSync(file))));
    }
  });

  it("policyReplyCertDefaultsToSevenDays", () => {
    const { keys, policyArgs } = certWorld();
    const out = tmp();
    const before = Date.now();
    expect(run(policy, policyArgs(out, "--reply-cert-svc", "orders", "--keyring", join(keys, "keyring.json"))).status).toBe(0);
    const cert = certAt(join(out, "reply-cert.json"));
    expect(cert.notAfter - before).toBeGreaterThanOrEqual(7 * 86_400_000);
    expect(cert.notAfter - before).toBeLessThan(7 * 86_400_000 + 60_000);
  });

  it("policyWritesNoReplyCertUnlessAsked", () => {
    const { keys, policyArgs } = certWorld();
    const out = tmp();
    expect(run(policy, policyArgs(out, "--keyring", join(keys, "keyring.json"))).status).toBe(0);
    expect(existsSync(join(out, "reply-cert.json"))).toBe(false);
  });

  it("policyRefusesAKeyringThatDoesNotVerify", () => {
    const { keys, policyArgs } = certWorld();
    const ring = ringAt(join(keys, "keyring.json"));
    const cases: Record<string, unknown> = {
      tampered: { ...ring, services: { ...ring.services, orders: ring.services.gateway } },
      unsigned: { services: ring.services, policy: ring.policy },
      "bad signature": { ...ring, sig: "!" },
      "window moved": { ...ring, notAfter: ring.notAfter + 1 },
      "window dropped": { services: ring.services, policy: ring.policy, sig: ring.sig },
      "window not an integer": { ...ring, notAfter: 1.5 },
    };
    for (const [name, bad] of Object.entries(cases)) {
      const path = join(tmp(), "keyring.json");
      writeFileSync(path, JSON.stringify(bad));
      const out = tmp();
      const r = run(policy, policyArgs(out, "--reply-cert-svc", "orders", "--keyring", path));
      expect(r.status, name).not.toBe(0);
      expect(r.stderr, name).toContain("keyring");
      expect(readdirSync(out), name).toEqual([]);
    }
  });

  it("policyRefusesAKeyringWithoutNotAfter", () => {
    // signed over its services and policy key alone, so only the missing window refuses it
    const { keys, policyArgs } = certWorld();
    const ring = ringAt(join(keys, "keyring.json"));
    const body = canonicalize({ policy: ring.policy, services: ring.services });
    const sig = encode(rawSign(readKey(join(keys, "policy.key")), utf8("paztport-keyring\ned25519\n" + body)));
    const path = join(tmp(), "keyring.json");
    writeFileSync(path, JSON.stringify({ services: ring.services, policy: ring.policy, sig }));
    const out = tmp();
    const r = run(policy, policyArgs(out, "--reply-cert-svc", "orders", "--keyring", path));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`${path} is not a keyring: no member notAfter`);
    expect(readdirSync(out)).toEqual([]);
  });

  it("policyRefusesAKeyringOfAnotherPolicyKey", () => {
    const { policyArgs } = certWorld();
    const { keys: otherKeys } = certWorld();
    const out = tmp();
    const r = run(policy, policyArgs(out, "--reply-cert-svc", "orders", "--keyring", join(otherKeys, "keyring.json")));
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain("policy key");
    expect(readdirSync(out)).toEqual([]);
  });

  it("policyRefusesAServiceTheKeyringLacks", () => {
    const { keys, policyArgs } = certWorld();
    // Names every plain object inherits are not services either.
    for (const svc of ["payment", "constructor", "__proto__", "toString"]) {
      const out = tmp();
      const r = run(policy, policyArgs(out, "--reply-cert-svc", svc, "--keyring", join(keys, "keyring.json")));
      expect(r.status, svc).not.toBe(0);
      expect(r.stderr, svc).toContain("no key for service");
      expect(readdirSync(out), svc).toEqual([]);
    }
  });

  it("policyReplyCertBadArgsExitNonZero", () => {
    const { keys, policyArgs } = certWorld();
    const ring = join(keys, "keyring.json");
    for (const extra of [
      ["--reply-cert-svc", "orders"],
      ["--reply-cert-days", "7"],
      ["--keyring", ring, "--reply-cert-days", "7"],
      ["--reply-cert-svc", "orders", "--keyring", ring, "--reply-cert-days", "0"],
      ["--reply-cert-svc", "orders", "--keyring", ring, "--reply-cert-days", "1.5"],
      ["--reply-cert-svc", "orders", "--keyring", ring, "--reply-cert-days", "x"],
      ["--reply-cert-svc", "orders", "--keyring", ring, "--reply-cert-days", "-1"],
      ["--reply-cert-svc", "orders", "--keyring", ring, "--reply-cert-days", "1e300"],
    ]) {
      const out = tmp();
      const r = run(policy, policyArgs(out, ...extra));
      expect(r.status, extra.join(" ")).toBe(2);
      expect(r.stderr, extra.join(" ")).toContain("Usage");
      expect(readdirSync(out), extra.join(" ")).toEqual([]);
    }
  });

  /** Every file under `dirs`, by path, as its bytes and modification time: what "writes nothing" compares. */
  function snapshot(...dirs: string[]): Record<string, string> {
    const files: Record<string, string> = {};
    for (const d of dirs) {
      if (!existsSync(d)) continue;
      for (const f of readdirSync(d, { recursive: true, encoding: "utf8" })) {
        const p = join(d, f);
        if (statSync(p).isFile()) files[p] = `${readFileSync(p, "base64")}@${statSync(p).mtimeMs}`;
      }
    }
    return files;
  }

  it("keygenWritesAKeyringWithAWindow", () => {
    const out = tmp();
    const before = Date.now();
    const r = run(keygen, ["--out", out, "--services", "a,b", "--policy-days", "30"]);
    const after = Date.now();
    expect(r.status, r.stderr).toBe(0);
    const ring = ringAt(join(out, "keyring.json"));
    expect(ring.notAfter).toBeGreaterThanOrEqual(before + 30 * DAY_MS);
    expect(ring.notAfter).toBeLessThanOrEqual(after + 30 * DAY_MS);
    expect(verifyKeyring(ring as SignedKeyring, ring.policy)).toBe(true);
    expect(r.stdout).toContain(`notAfter ${ring.notAfter}`);
    // a lifetime past 2^53 - 1 ms is refused, as is anything but a positive whole number of days
    for (const bad of ["0", "-1", "1.5", "x", "", "1e300", "200000000"]) {
      const empty = tmp();
      const b = run(keygen, ["--out", empty, "--services", "a", "--policy-days", bad]);
      expect(b.status, bad).toBe(2);
      expect(b.stderr, bad).toContain("Usage");
      expect(readdirSync(empty), bad).toEqual([]);
    }
  });

  it("rebuildSignsRootAndKeyringWithLifetime", () => {
    const { keys, policyArgs } = certWorld();
    const before = ringAt(join(keys, "keyring.json"));
    const out = tmp();
    const start = Date.now();
    const r = run(policy, policyArgs(out, "--keyring", join(keys, "keyring.json"), "--policy-days", "30"));
    const end = Date.now();
    expect(r.status, r.stderr).toBe(0);
    const root = rootAt(join(out, "root.json"));
    const ring = ringAt(join(keys, "keyring.json"));
    // both signed until the one notAfter
    expect(root.notAfter).toBeGreaterThanOrEqual(start + 30 * DAY_MS);
    expect(root.notAfter).toBeLessThanOrEqual(end + 30 * DAY_MS);
    expect(ring.notAfter).toBe(root.notAfter);
    expect(Object.keys(fileAt(join(keys, "keyring.json")))).toEqual(["notAfter", "policy", "services", "sig"]);
    expect(verifyRoot(root, before.policy)).toBe(true);
    expect(verifyKeyring(ring as SignedKeyring, before.policy)).toBe(true);
    expect(ring.services).toEqual(before.services);
    expect(ring.policy).toBe(before.policy);
    // only file names and notAfter are printed
    expect(r.stdout).toContain(join(keys, "keyring.json"));
    expect(r.stdout).toContain(join(out, "root.json"));
    expect(r.stdout).toContain(`notAfter ${root.notAfter}`);
    for (const secret of [ring.policy, ring.sig!, root.sig, root.root, readKey(join(keys, "policy.key"))]) {
      expect(r.stdout + r.stderr).not.toContain(secret);
    }
  });

  it("rebuildRefusesForeignKeyring", () => {
    const { keys, policyArgs } = certWorld();
    const { keys: otherKeys } = certWorld();
    const ring = ringAt(join(keys, "keyring.json"));
    const cases: Record<string, unknown> = {
      "another policy key's": ringAt(join(otherKeys, "keyring.json")),
      tampered: { ...ring, services: { ...ring.services, orders: ring.services.gateway } },
      unsigned: { services: ring.services, policy: ring.policy },
    };
    for (const [name, bad] of Object.entries(cases)) {
      writeFileSync(join(keys, "keyring.json"), JSON.stringify(bad));
      const out = tmp();
      const before = snapshot(keys);
      const r = run(policy, policyArgs(out, "--keyring", join(keys, "keyring.json")));
      expect(r.status, name).toBe(2);
      expect(r.stderr, name).toContain("refused");
      expect(r.stderr, name).toContain("keyring");
      expect(snapshot(keys), name).toEqual(before);
      expect(readdirSync(out), name).toEqual([]);
    }
    const out = tmp();
    const r = run(policy, policyArgs(out, "--keyring", join(keys, "missing.json")));
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("refused");
    expect(existsSync(join(keys, "missing.json"))).toBe(false);
    expect(readdirSync(out)).toEqual([]);
  });

  /** A built policy: keys, a root and bundles in `out`, all as the tools write them. */
  function builtWorld(...extra: string[]) {
    const world = certWorld();
    const out = tmp();
    const r = run(policy, world.policyArgs(out, "--keyring", join(world.keys, "keyring.json"), ...extra));
    expect(r.status, r.stderr).toBe(0);
    const renewArgs = (...more: string[]) => ["--renew", "--policy-key", join(world.keys, "policy.key"), "--keyring", join(world.keys, "keyring.json"), "--out", out, ...more];
    return { ...world, out, renewArgs };
  }

  it("renewKeepsTreeAndProofs", () => {
    const { keys, out, yamlPath, renewArgs } = builtWorld("--policy-days", "1");
    const built = rootAt(join(out, "root.json"));
    const ringBefore = ringAt(join(keys, "keyring.json"));
    const bundles = snapshot(out);
    delete bundles[join(out, "root.json")];
    // renewal reads no paths file: a narrowed one is not looked at
    writeFileSync(yamlPath, "paths:\n  - [orders, gateway]\n");
    const r = run(policy, renewArgs("--policy-days", "30", "--reply-cert-svc", "orders"));
    expect(r.status, r.stderr).toBe(0);
    const renewed = rootAt(join(out, "root.json"));
    expect(renewed.rootId).toBe(built.rootId);
    expect(renewed.root).toBe(built.root);
    expect(renewed.notAfter).toBeGreaterThan(built.notAfter);
    expect(Object.keys(fileAt(join(out, "root.json")))).toEqual(["notAfter", "root", "rootId", "sig"]);
    expect(verifyRoot(renewed, ringBefore.policy)).toBe(true);
    // the bundles are untouched and still prove against the renewed root
    const after = snapshot(out);
    delete after[join(out, "root.json")];
    delete after[join(out, "reply-cert.json")];
    expect(after).toEqual(bundles);
    const bundle = bundleAt(join(out, "proofs-gateway.json"));
    expect(bundle.rootId).toBe(renewed.rootId);
    expect(verifyProof(bundle.proofs["gateway/orders"] as MerkleProof, "gateway/orders", decode(renewed.root))).toBe(true);
    // the keyring is renewed beside it, and the certificate reissued
    const ring = ringAt(join(keys, "keyring.json"));
    expect(ring.notAfter).toBe(renewed.notAfter);
    expect(ring.services).toEqual(ringBefore.services);
    expect(verifyKeyring(ring as SignedKeyring, ringBefore.policy)).toBe(true);
    const cert = certAt(join(out, "reply-cert.json"));
    expect(verifyReplyCert(cert, ring.policy)).toBe(true);
    expect(cert.key).toBe(ring.services.orders);
    expect(r.stdout).toContain(`notAfter ${renewed.notAfter}`);
    expect(r.stdout).toContain(join(out, "root.json"));
    for (const secret of [ring.policy, ring.sig!, renewed.sig, renewed.root, cert.sig, readKey(join(keys, "policy.key"))]) {
      expect(r.stdout + r.stderr).not.toContain(secret);
    }
  });

  it("renewRefusesForeignRoot", () => {
    const { keys, out, renewArgs } = builtWorld();
    const { out: otherOut } = builtWorld();
    const built = rootAt(join(out, "root.json"));
    const cases: Record<string, unknown> = {
      "another policy key's": rootAt(join(otherOut, "root.json")),
      "window moved": { ...built, notAfter: built.notAfter + 1 },
      "not a root": { rootId: built.rootId },
    };
    for (const [name, bad] of Object.entries(cases)) {
      writeFileSync(join(out, "root.json"), JSON.stringify(bad));
      const before = snapshot(keys, out);
      const r = run(policy, renewArgs("--reply-cert-svc", "orders"));
      expect(r.status, name).toBe(2);
      expect(r.stderr, name).toContain("refused");
      expect(r.stderr, name).toContain("root.json");
      expect(snapshot(keys, out), name).toEqual(before);
    }
  });

  it("renewRefusesARootWithAFractionalNotAfter", () => {
    const { keys, out, renewArgs } = builtWorld();
    const rootPath = join(out, "root.json");
    const text = readFileSync(rootPath, "utf8").replace(/("notAfter": ?)(\d+)/, "$1$2.0");
    expect(text).toMatch(/"notAfter": ?\d+\.0/);
    writeFileSync(rootPath, text);
    const before = snapshot(keys, out);
    const r = run(policy, renewArgs());
    expect(r.status).toBe(2);
    expect(r.stderr).toContain(`${rootPath} is missing or not a signed root`);
    expect(snapshot(keys, out)).toEqual(before);
  });

  it("renewRefusesForeignKeyring", () => {
    const { keys, out, renewArgs } = builtWorld();
    const { keys: otherKeys } = builtWorld();
    const ring = ringAt(join(keys, "keyring.json"));
    const cases: Record<string, unknown> = {
      "another policy key's": ringAt(join(otherKeys, "keyring.json")),
      tampered: { ...ring, services: { ...ring.services, orders: ring.services.gateway } },
      "window moved": { ...ring, notAfter: ring.notAfter + 1 },
    };
    for (const [name, bad] of Object.entries(cases)) {
      writeFileSync(join(keys, "keyring.json"), JSON.stringify(bad));
      const before = snapshot(keys, out);
      const r = run(policy, renewArgs());
      expect(r.status, name).toBe(2);
      expect(r.stderr, name).toContain("refused");
      expect(r.stderr, name).toContain("keyring");
      expect(snapshot(keys, out), name).toEqual(before);
    }
  });

  it("renewRefusesMaterialWithoutNotAfterAndWritesNothing", () => {
    // each signed over its other fields alone, so only the missing window refuses it
    const { keys, out, renewArgs } = builtWorld();
    const built = rootAt(join(out, "root.json"));
    const ring = ringAt(join(keys, "keyring.json"));
    const priv = readKey(join(keys, "policy.key"));
    const rootFile = readFileSync(join(out, "root.json"), "utf8");
    const rootBody = canonicalize({ root: built.root, rootId: built.rootId });
    const noRootWindow = { rootId: built.rootId, root: built.root, sig: encode(rawSign(priv, utf8("paztport-root\ned25519\n" + rootBody))) };
    const ringBody = canonicalize({ policy: ring.policy, services: ring.services });
    const noRingWindow = { services: ring.services, policy: ring.policy, sig: encode(rawSign(priv, utf8("paztport-keyring\ned25519\n" + ringBody))) };
    for (const [name, file, bad, why] of [
      ["root", join(out, "root.json"), noRootWindow, "is missing or not a signed root"],
      ["keyring", join(keys, "keyring.json"), noRingWindow, "is not a keyring: no member notAfter"],
    ] as const) {
      writeFileSync(join(out, "root.json"), rootFile);
      writeFileSync(file, JSON.stringify(bad));
      const before = snapshot(keys, out);
      const r = run(policy, renewArgs());
      expect(r.status, name).toBe(2);
      expect(r.stderr, name).toContain(`${file} ${why}`);
      expect(snapshot(keys, out), name).toEqual(before);
    }
  });

  it("renewAcceptsExpired", () => {
    const { keys, out, renewArgs } = builtWorld();
    const built = rootAt(join(out, "root.json"));
    const ring = ringAt(join(keys, "keyring.json"));
    const priv = readKey(join(keys, "policy.key"));
    writeFileSync(join(out, "root.json"), JSON.stringify(signRenewedRoot(built, 1000, priv)));
    writeFileSync(join(keys, "keyring.json"), JSON.stringify(renewKeyring(ring as SignedKeyring, 1000, priv)));
    const r = run(policy, renewArgs());
    expect(r.status, r.stderr).toBe(0);
    const now = Date.now();
    const renewed = rootAt(join(out, "root.json"));
    expect(isCurrent(renewed, now)).toBe(true);
    expect(renewed.rootId).toBe(built.rootId);
    expect(renewed.root).toBe(built.root);
    expect(verifyRoot(renewed, ring.policy)).toBe(true);
    const renewedRing = ringAt(join(keys, "keyring.json"));
    expect(isCurrent(renewedRing, now)).toBe(true);
    expect(verifyKeyring(renewedRing as SignedKeyring, ring.policy)).toBe(true);
  });

  it("policyLifetimeAndModeBadArgsExitNonZero", () => {
    const { keys, yamlPath, out: built, renewArgs } = builtWorld();
    const ring = join(keys, "keyring.json");
    const key = join(keys, "policy.key");
    const rebuild = ["--paths", yamlPath, "--policy-key", key, "--keyring", ring];
    for (const args of [
      ["--paths", yamlPath, "--policy-key", key],
      [...rebuild, "--policy-days", "0"],
      [...rebuild, "--policy-days", "1.5"],
      [...rebuild, "--policy-days", "x"],
      [...rebuild, "--policy-days", "200000000"],
      ["--renew", "--policy-key", key],
      ["--renew", "--paths", yamlPath, "--policy-key", key, "--keyring", ring],
      ["--renew", "--depth", "8", "--policy-key", key, "--keyring", ring],
    ]) {
      const out = tmp();
      const before = snapshot(keys);
      const r = run(policy, [...args, "--out", out]);
      expect(r.status, args.join(" ")).toBe(2);
      expect(r.stderr, args.join(" ")).toContain("Usage");
      expect(readdirSync(out), args.join(" ")).toEqual([]);
      expect(snapshot(keys), args.join(" ")).toEqual(before);
    }
    const before = snapshot(keys, built);
    const r = run(policy, renewArgs("--policy-days", "0"));
    expect(r.status).toBe(2);
    expect(snapshot(keys, built)).toEqual(before);
  });

  it("badArgsExitNonZero", () => {
    const r = run(keygen, ["--services", "a"]);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("Usage");
    const p = run(policy, ["--paths", "x"]);
    expect(p.status).toBe(2);
    expect(p.stderr).toContain("Usage");
  });
});

describe("readKey", () => {
  it("trims the space, tab, line feed and carriage return around a key and nothing else", () => {
    const dir = mkdtempSync(join(tmpdir(), "paztport-readkey-"));
    try {
      const file = join(dir, "svc.key");
      const key = generateKeyPair().privateKey;
      writeFileSync(file, ` \t\r\n${key}\n\r\t `);
      expect(readKey(file)).toBe(key);
      // any other character stays in the text, which is then no key text: the file is refused, naming it
      for (const c of ["\u00a0", "\u000b", "\u000c", "\u0085", "\ufeff", "\u3000"]) {
        writeFileSync(file, `${c}${key}${c}`);
        expect(isKeyText(`${c}${key}${c}`), c.codePointAt(0)!.toString(16)).toBe(false);
        expect(() => readKey(file), c.codePointAt(0)!.toString(16)).toThrow(file);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("refuses a key that names no suite, naming the file and never quoting the key", () => {
    const dir = mkdtempSync(join(tmpdir(), "paztport-readkey-"));
    try {
      const file = join(dir, "svc.key");
      const key = generateKeyPair().privateKey;
      const bare = key.slice("ed25519.".length);
      for (const text of [bare, "", "abc", `ed25519.${bare}.`, `${key} ${key}`]) {
        writeFileSync(file, text);
        let message = "";
        try {
          readKey(file);
        } catch (e) {
          message = (e as Error).message;
        }
        expect(message, text).toContain(file);
        expect(message, text).toContain("make new keys");
        for (const needle of ["MC4CAQAw", bare, key]) expect(message.includes(needle), text).toBe(false);
      }
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
