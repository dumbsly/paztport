// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { describe, expect, it } from "vitest";
import { decode, encode } from "../../src/encoding/b64url.ts";
import { keyFileText, keyTextOf } from "../../src/encoding/key-file.ts";

const KEY = encode(new Uint8Array(32).fill(7));
const NOT_JSON_WHITESPACE = ["\u00a0", "\u000b", "\u000c", "\u0085", "\ufeff", "\u3000"];

describe("keyFileText", () => {
  it("removes exactly the space, tab, line feed and carriage return around the text", () => {
    expect(keyFileText(` \t\r\n${KEY}\n\r\t `)).toBe(KEY);
    expect(keyFileText("")).toBe("");
    expect(keyFileText(" \r\n")).toBe("");
  });

  it("keeps every other character, so a key surrounded by one does not decode", () => {
    for (const c of NOT_JSON_WHITESPACE) {
      expect(keyFileText(`${c}${KEY}${c}`), c.codePointAt(0)!.toString(16)).toBe(`${c}${KEY}${c}`);
      expect(() => decode(keyFileText(`${c}${KEY}`))).toThrow();
      expect(() => decode(keyFileText(`${KEY}${c}`))).toThrow();
    }
  });

  it("keeps whitespace inside the text", () => {
    expect(keyFileText(" a b\n")).toBe("a b");
  });
});

// wire.md, Keys and files: "A key file or a pin whose value is not key text is malformed, and its reader refuses it
// and names the file; one written for an earlier wire version, whose key names no suite, is such a file."
describe("keyTextOf", () => {
  const TEXT = `ed25519.${KEY}`;

  it("is the key text a file holds, without the JSON whitespace around it", () => {
    expect(keyTextOf(TEXT)).toBe(TEXT);
    expect(keyTextOf(` \t\r\n${TEXT}\n\r\t `)).toBe(TEXT);
    // a key in a suite this SDK does not implement is a key text: what it can be used for is not the reader's to say
    expect(keyTextOf("mldsa44.AAAA\n")).toBe("mldsa44.AAAA");
  });

  it("refuses a key that names no suite, and any other text that is not key text", () => {
    for (const text of [KEY, `${KEY}\n`, "", " \r\n", "ed25519.", `.${KEY}`, `Ed25519.${KEY}`, `ed25519.${KEY}=`, `ed25519. ${KEY}`, `ed25519.${KEY} x`]) {
      expect(() => keyTextOf(text), text).toThrow("not a key text (<suite>.<base64url>)");
    }
  });

  it("refuses a key surrounded by a character that is not JSON whitespace", () => {
    for (const c of NOT_JSON_WHITESPACE) {
      expect(() => keyTextOf(`${c}${TEXT}`), c.codePointAt(0)!.toString(16)).toThrow("not a key text");
      expect(() => keyTextOf(`${TEXT}${c}`), c.codePointAt(0)!.toString(16)).toThrow("not a key text");
    }
  });

  it("says to make new keys, and never quotes the file's text", () => {
    let message = "";
    try {
      keyTextOf(`${KEY}\n`);
    } catch (e) {
      message = (e as Error).message;
    }
    expect(message).toContain("a key that names no signature suite was written for an earlier wire version, so make new keys");
    expect(message).not.toContain(KEY);
    expect(message).not.toContain(KEY.slice(0, 8));
  });
});
