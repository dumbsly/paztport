// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import {
  isUsablePublicKey,
  keyTextOf,
  MalformedKeyText,
  readKeyringFile,
  readProofBundleFile,
  readReplyCertFile,
  readRootFile,
  routeOf,
  type ReplyCert,
} from "@paztport/core";
import { checkServerPolicy, type ServerPolicy } from "@paztport/mcp";

/** The entry every server of these demos signs its responses and session replies as; the client harness names it too. */
const ENTRY = "mcp-entry";

/** What tells one demo server from another: its tools service, the id clients name in receivers, and its instance. */
export type ServerIdentity = { tools: string; serverId: string; inst: string };

/** The mock GitHub server of the agents demo. */
const GITHUB: ServerIdentity = { tools: "github-tools", serverId: "github", inst: "mock-github-1" };

/** The fix for files that are missing, malformed, expired, or that do not agree with each other. */
const REGENERATE = "regenerate the demo keys with npm run setup-demo -- --force";

/**
 * The key text the key file or pin at `path` holds. A file that holds none, as one written for an earlier wire version
 * does, is refused naming the file and the fix, never quoting its text.
 */
function readKey(path: string): string {
  const text = readFileSync(path, "utf8");
  try {
    return keyTextOf(text);
  } catch (e) {
    throw new Error(`${path} is ${(e as Error).message}: ${REGENERATE}`);
  }
}

/** Runs the SDK's whole server-policy check at `now`; its refusal is passed on with where the files came from and the fix. */
function validateServerConfig(cfg: ServerPolicy, dir: string, now: number): void {
  try {
    checkServerPolicy(cfg, now);
  } catch (e) {
    throw new Error(`${(e as Error).message} (loaded from ${dir}): ${REGENERATE}`);
  }
}

/**
 * What a refusal of a file adds after the SDK's refusal `e`: for a value that is not a key text, what most often
 * causes it, a file written for an earlier wire version; nothing for any other refusal.
 */
function earlierWireVersion(e: unknown): string {
  return e instanceof MalformedKeyText ? `: ${MalformedKeyText.EARLIER_WIRE_VERSION}` : "";
}

/** The file `name` in `dir` as `read` reads it; a file that does not read is refused naming the file and the fix. */
function readAs<T>(dir: string, name: string, read: (bytes: Uint8Array) => T): T {
  const bytes = readFileSync(join(dir, name));
  try {
    return read(bytes);
  } catch (e) {
    throw new Error(`malformed ${name} in ${dir}: ${(e as Error).message}${earlierWireVersion(e)}: ${REGENERATE}`);
  }
}

/**
 * Reads reply-cert.json; a missing or malformed one throws naming the file and the fix, and one that holds a key
 * with no suite also says that an earlier wire version wrote it.
 */
function readReplyCert(path: string): ReplyCert {
  if (!existsSync(path)) {
    throw new Error(`${path} is missing: ${REGENERATE}`);
  }
  try {
    return readReplyCertFile(readFileSync(path));
  } catch (e) {
    const why = e instanceof MalformedKeyText ? `: ${e.message}${earlierWireVersion(e)}` : "";
    throw new Error(`${path} is not a reply certificate${why}: ${REGENERATE}`);
  }
}

/**
 * Loads and validates the files the policy-tool keygen and policy CLIs write into one directory, including the
 * reply certificate, and the client policy key the server pins (client-policy.pub, written by setup-demo), which must
 * be a public key this SDK can use. It reads
 * no policy private key, and leaves every judgement of the material, its signatures, lifetime and agreement, to the
 * SDK's checkServerPolicy at `now`. The root is read whole and the keyring's window kept; a window that is missing or
 * not an integer is refused. `identity` names the server the files are for; left out, the agents demo's GitHub server.
 */
export function loadServerConfig(dir: string, now: number = Date.now(), identity: ServerIdentity = GITHUB): ServerPolicy {
  // the two simulated services the server signs every response as, entry first
  const hops = [ENTRY, identity.tools] as const;
  const route = routeOf(hops);
  const ring = readAs(dir, "keyring.json", readKeyringFile);
  const signedRoot = readAs(dir, "root.json", readRootFile);
  const bundle = readAs(dir, "proofs-mcp-entry.json", readProofBundleFile);
  const routeProof = Object.hasOwn(bundle.proofs, route) ? bundle.proofs[route] : undefined;
  if (routeProof === undefined) {
    throw new Error(`proofs-mcp-entry.json has no proof for ${route}`);
  }
  const certPath = join(dir, "reply-cert.json");
  const replyCert = readReplyCert(certPath);
  const pinPath = join(dir, "client-policy.pub");
  if (!existsSync(pinPath)) {
    throw new Error(`${pinPath} is missing: ${REGENERATE}`);
  }
  const clientPin = readKey(pinPath);
  // the SDK opens unsafe sessions for a pinned key it cannot use; this demo has one client, so it refuses to start
  if (!isUsablePublicKey(clientPin)) {
    throw new Error(`${pinPath} is not a public key this server can use: ${REGENERATE}`);
  }
  const cfg: ServerPolicy = {
    policyPublicKey: ring.policy,
    signingKeys: { [ENTRY]: readKey(join(dir, `${ENTRY}.key`)), [identity.tools]: readKey(join(dir, `${identity.tools}.key`)) },
    keyring: ring.services,
    keyringSig: ring.sig,
    keyringNotAfter: ring.notAfter,
    replyCert,
    signedRoot,
    routeProof,
    inst: identity.inst,
    hops,
    serverId: identity.serverId,
    pinnedClientKeys: [clientPin],
    // the demo client's run origin signs as "session" (setup-demo names it in the client chain)
    clientOrigins: ["session"],
  };
  validateServerConfig(cfg, dir, now);
  return cfg;
}
