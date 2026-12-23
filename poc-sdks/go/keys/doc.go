// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

// Package keys holds the protocol's signature keys, the suites they belong to and the files that hold them.
//
// A key is written as its key text (spec wire.md, Suites): the name of its signature suite, a '.', then the
// canonical base64url of the key as that suite encodes it. A suite fixes the algorithm, the encodings of its keys,
// the length of a signature and the rule a verifier holds a signature to. This package builds one, [Ed25519]:
// a public key is its X.509 SubjectPublicKeyInfo DER and a private key its PKCS#8 DER, each in the one layout the
// spec gives.
//
// Reading a key text has three outcomes. A malformed text is an error, so the object that holds it does not
// read. A well-formed text in a suite this package does not build, or in [Ed25519] with bytes that are not a
// public key, reads as a [Public] that verifies nothing: its service is known and its signatures fail. A process's
// own private key that cannot be used is an error ([ParsePrivate]). Key texts are compared as text, so the same
// bytes under two suites are two keys, and a [Public] compares with ==.
//
// [Sign] and [Verify] take a message's domain prefix and its body, and are the only code that makes or checks a
// signature. Both build the signed bytes with [SignedBytes], the one place a domain prefix, a suite name and a
// body meet, so a signature made under one suite is never one under another. The Ed25519 primitive, with the
// strict rule in front of it, is reached from nowhere else.
//
// A key file holds one key text, and its readers trim the space, tab, line feed and carriage return around it,
// JSON's whitespace, and nothing else. A pin, the policy public key a service trusts, is kept as its text and
// compared with a keyring's policy key as text. No error here quotes a key, and no print of a [Private] writes its
// text or its seed, wherever the value sits: see [Private] for how, and [Public] for what is and is not kept out
// of output for a public key.
package keys
