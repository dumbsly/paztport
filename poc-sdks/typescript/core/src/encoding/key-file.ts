// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

import { isKeyText } from "../crypto/crypto.ts";

const JSON_WHITESPACE = new Set([" ", "\t", "\n", "\r"]);

/**
 * The text of a key file without its surrounding space, tab, line feed and carriage return, the whitespace of
 * RFC 8259. Any other character, a byte order mark or a no-break space included, stays in the text.
 * Internal: it checks nothing, so index.ts exports only keyTextOf, the reader of a key file.
 */
export function keyFileText(text: string): string {
  let from = 0;
  let to = text.length;
  while (from < to && JSON_WHITESPACE.has(text[from]!)) from++;
  while (to > from && JSON_WHITESPACE.has(text[to - 1]!)) to--;
  return text.slice(from, to);
}

/**
 * The key text a key file or a pin holds (spec wire.md, Keys and files): `text` without its surrounding JSON
 * whitespace, which must be a key text by its grammar. Throws otherwise, never quoting the file's text: a key that
 * names no suite is one an earlier wire version wrote, and the message says to make new keys. The caller names the
 * file.
 */
export function keyTextOf(text: string): string {
  const key = keyFileText(text);
  if (!isKeyText(key)) {
    throw new Error(
      "not a key text (<suite>.<base64url>): a key that names no signature suite was written for an earlier wire version, so make new keys",
    );
  }
  return key;
}
