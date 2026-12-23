// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { generateKeyPair, utf8 } from "../../src/crypto/crypto.ts";
import { decode, encode } from "../../src/encoding/b64url.ts";
import { canonicalize } from "../../src/encoding/jcs.ts";
import { keyringSigningBytes, signKeyring, verifyKeyring } from "../../src/policy/keyring.ts";
import type { SignedKeyring } from "../../src/policy/keyring.ts";
import { buildPolicy } from "../../src/policy/policy.ts";
import { issueReplyCert, renewKeyring, renewRoot } from "../../src/policy/policy-owner.ts";
import { signRoot, verifyRoot, type SignedRoot } from "../../src/policy/root.ts";
import { verifyReplyCert } from "../../src/session/reply-cert.ts";
import { rawSign } from "../helpers/raw-sign.ts";

const OLD = 1_000;
const NEW = 4_102_444_800_000;

const policy = generateKeyPair();
const other = generateKeyPair();

const services = () => ({ orders: generateKeyPair().publicKey });
const ring = (named: { publicKey: string }, signer: { publicKey: string; privateKey: string }, notAfter: number): SignedKeyring =>
  signKeyring(services(), named.publicKey, signer.privateKey, notAfter);

describe("policy owner", () => {
  it("renewsAKeyringEvenWhenExpired", () => {
    const expired = ring(policy, policy, OLD);
    const renewed = renewKeyring(expired, NEW, policy.privateKey);
    expect(renewed.notAfter).toBe(NEW);
    expect(renewed.services).toEqual(expired.services);
    expect(verifyKeyring(renewed, policy.publicKey)).toBe(true);
  });

  it("namesAServiceThatIsNotARouteNodeInsteadOfBlamingTheKey", () => {
    // self-signed over the bad name, which only code can build: signKeyring refuses it
    const services = { "a/b": generateKeyPair().publicKey };
    const sig = encode(rawSign(policy.privateKey, keyringSigningBytes(policy.publicKey, services, NEW, "ed25519")));
    const bad = { policy: policy.publicKey, services, sig, notAfter: NEW };
    expect(() => renewKeyring(bad, NEW, policy.privateKey)).toThrow(`route node "a/b" must not contain '/'`);
  });

  it("refusesAKeyringThatDoesNotVerifyUnderTheKeyItNames", () => {
    const signed = ring(policy, policy, NEW);
    const tampered = { ...signed, services: services() };
    const { sig: _sig, ...unsigned } = signed;
    expect(() => renewKeyring(tampered, NEW, policy.privateKey)).toThrow("keyring is not signed by its policy key");
    expect(() => renewKeyring(unsigned as SignedKeyring, NEW, policy.privateKey)).toThrow("keyring is not signed by its policy key");
    expect(() => renewKeyring(ring(other, other, NEW), NEW, policy.privateKey)).toThrow("keyring is not signed by this policy key");
  });

  it("renewsARootOnlyIfThisKeySignedIt", () => {
    const built = buildPolicy([["gateway", "orders"]], 4, policy.privateKey, OLD).signedRoot;
    const renewed = renewRoot(built, policy.publicKey, NEW, policy.privateKey);
    expect(renewed.rootId).toBe(built.rootId);
    expect(renewed.root).toBe(built.root);
    expect(renewed.notAfter).toBe(NEW);
    expect(verifyRoot(renewed, policy.publicKey)).toBe(true);
    expect(() => renewRoot(built, other.publicKey, NEW, other.privateKey)).toThrow("root is not signed by this policy key");
  });

  it("refusesAKeyringOrRootWithoutNotAfter", () => {
    // each signed by this policy key over its other fields alone, so only the missing window refuses it
    const ringFields = { policy: policy.publicKey, services: services() };
    const ring = { ...ringFields, sig: encode(rawSign(policy.privateKey, utf8("paztport-keyring\ned25519\n" + canonicalize(ringFields)))) } as unknown as SignedKeyring;
    expect(() => renewKeyring(ring, NEW, policy.privateKey)).toThrow("keyring is not signed by its policy key");
    const root = { rootId: "root-1", root: encode(new Uint8Array(32)) };
    const unwindowed = { ...root, sig: encode(rawSign(policy.privateKey, utf8(`${root.rootId}|${root.root}`))) } as unknown as SignedRoot;
    expect(() => renewRoot(unwindowed, policy.publicKey, NEW, policy.privateKey)).toThrow("root is not signed by this policy key");
  });

  it("refusesToRenewARootWithAPrivateKeyThatIsNotThePolicyKeysOwn", () => {
    const root = signRoot(new Uint8Array(32), "root-1", policy.privateKey, OLD);
    expect(() => renewRoot(root, policy.publicKey, NEW, other.privateKey)).toThrow("root is not signed by this policy key");
  });

  it("refusesToRenewARootAgainstAPolicyKeyItCannotUse", () => {
    const root = signRoot(new Uint8Array(32), "root-1", policy.privateKey, OLD);
    const bytes = policy.publicKey.slice("ed25519.".length);
    // the policy key with a trailing byte still decodes in node:crypto, but is not the 44-byte Ed25519 SPKI
    const trailingByte = `ed25519.${encode(Uint8Array.from([...decode(bytes), 0]))}`;
    const cannotUse = [
      // malformed: no key text at all, and the key as an earlier wire version wrote it, with no suite
      undefined, null, "", "not base64url!", encode(new Uint8Array(12)), bytes, "ed25519.",
      // well formed, with bytes that are not an Ed25519 public key
      `ed25519.${encode(new Uint8Array(12))}`, trailingByte,
      // well formed, in a suite this SDK does not implement, the policy key's own bytes among them
      "mldsa44.AAAA", `mldsa44.${bytes}`,
    ];
    for (const key of cannotUse) {
      expect(() => renewRoot(root, key as unknown as string, NEW, policy.privateKey), String(key)).toThrow(
        new Error("root cannot be checked: the policy key is not a public key this tool can use"),
      );
    }
  });

  it("issuesAReplyCertOnlyForTheKeyTheKeyringHolds", () => {
    const k = ring(policy, policy, NEW);
    const cert = issueReplyCert(k, "orders", NEW, policy.privateKey);
    expect(cert.key).toBe(k.services.orders);
    expect(cert.svc).toBe("orders");
    expect(cert.notAfter).toBe(NEW);
    expect(verifyReplyCert(cert, policy.publicKey)).toBe(true);
    expect(() => issueReplyCert(k, "payment", NEW, policy.privateKey)).toThrow("keyring has no key for service payment");
    expect(() => issueReplyCert(k, "toString", NEW, policy.privateKey)).toThrow("keyring has no key for service toString");
  });

  it("refusesACertFromAKeyringThatDoesNotVerifyOrIsAnotherKeys", () => {
    const signed = ring(policy, policy, NEW);
    const tampered = { ...signed, services: services() };
    expect(() => issueReplyCert(tampered, "orders", NEW, policy.privateKey)).toThrow("keyring is not signed by its policy key");
    expect(() => issueReplyCert(ring(other, other, NEW), "orders", NEW, policy.privateKey)).toThrow("keyring is not signed by this policy key");
  });
});
