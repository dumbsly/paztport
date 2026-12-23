// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package keys

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
)

// Ed25519 is the name of the suite this package builds (spec wire.md, The ed25519 suite): pure Ed25519, RFC
// 8032, with no pre-hash and no context, over the signed bytes. Its public key is the 44-byte X.509
// SubjectPublicKeyInfo DER, its private key the 48-byte PKCS#8 DER, and its signature 64 bytes.
const Ed25519 = "ed25519"

// The suite's sizes, as crypto/ed25519 names them.
const (
	ed25519PublicSize  = ed25519.PublicKeySize
	ed25519PrivateSize = ed25519.PrivateKeySize
)

// The DER that opens each encoding, the same for every Ed25519 key. SubjectPublicKeyInfo is
// SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING { no unused bits, the 32-byte key } }, and PKCS#8
// SEQUENCE { INTEGER 0, SEQUENCE { OID 1.3.101.112 }, OCTET STRING { OCTET STRING { the 32-byte seed } } }. An
// Ed25519 key has one such layout each, so the readers take these exact bytes and nothing else: no other
// algorithm, no optional attribute, no public key beside the seed.
var (
	spkiPrefix  = []byte{0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00}
	pkcs8Prefix = []byte{0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20}
)

// ed25519Public returns the 32-byte key A that spki holds, and whether spki is the suite's public key: rule 1,
// exactly the 12-byte prefix then the key. Other bytes that hold the same A, such as a DER length in long form
// or a trailing byte, are not.
func ed25519Public(spki []byte) (a [ed25519PublicSize]byte, ok bool) {
	if len(spki) != len(spkiPrefix)+ed25519PublicSize || !bytes.HasPrefix(spki, spkiPrefix) {
		return a, false
	}
	copy(a[:], spki[len(spkiPrefix):])
	return a, true
}

// ed25519Private returns the private key pkcs8 holds, as crypto/ed25519 holds one, and its public key's
// SubjectPublicKeyInfo, and whether pkcs8 is the suite's private key: exactly the 16-byte prefix then the
// 32-byte seed.
func ed25519Private(pkcs8 []byte) (key [ed25519PrivateSize]byte, spki []byte, ok bool) {
	if len(pkcs8) != len(pkcs8Prefix)+ed25519.SeedSize || !bytes.HasPrefix(pkcs8, pkcs8Prefix) {
		return key, nil, false
	}
	priv := ed25519.NewKeyFromSeed(pkcs8[len(pkcs8Prefix):])
	copy(key[:], priv)
	return key, append(bytes.Clone(spkiPrefix), priv[ed25519.SeedSize:]...), true
}

// ed25519Generate returns the PKCS#8 of a new private key.
func ed25519Generate() ([]byte, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return append(bytes.Clone(pkcs8Prefix), priv.Seed()...), nil
}

// ed25519Sign returns key's signature over msg.
func ed25519Sign(key [ed25519PrivateSize]byte, msg []byte) []byte {
	return ed25519.Sign(ed25519.PrivateKey(key[:]), msg)
}

// ed25519Verify reports whether sig is the signature of the 32-byte key a over msg under rules 2 to 5 of the
// suite's rule: crypto/ed25519's check of [S]B = R + [k]A with no multiplication by the cofactor, which RFC
// 8032 §5.1.7 permits in place of its cofactored equation, and in front of it S below the group order, and R
// and A canonical and not of small order. Libraries choose differently on those encodings; checking them here
// makes every SDK refuse the same bytes. It never panics: a key that is not 32 bytes or a signature that is not
// 64 is false.
func ed25519Verify(a, msg, sig []byte) bool {
	if len(a) != ed25519PublicSize || len(sig) != ed25519.SignatureSize || !strictEncodings(a, sig) {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(a), msg, sig)
}

// verifyStrict is the suite's whole rule on bare bytes: spki is the public key as the suite encodes it, the
// bytes after "ed25519." in a key text, and msg the message whole, with no domain prefix or suite line added.
// Only the replay of spec/vectors/ed25519.json calls it, since its cases give a key and a message so; every
// other check of a signature goes through Verify, which builds the signed bytes.
func verifyStrict(spki, msg, sig []byte) bool {
	a, ok := ed25519Public(spki)
	return ok && ed25519Verify(a[:], msg, sig)
}
