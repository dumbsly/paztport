// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package vectors

import "testing"

// The fixtures http-v5.json's rules section shares between its cases: keys, each organisation's policy
// material, client certificates and handshake bodies. They are handed over as the file holds them, as
// text or bytes, never as SDK values, so that each package's tests read them with the SDK's own readers.

// rulesFile is the vector file holding the rules section paztporthttp's tests read.
const rulesFile = "http-v5.json"

// Rules returns http-v5.json's rules section.
func Rules(t testing.TB) Node {
	t.Helper()
	return Load(t, rulesFile).Get("rules")
}

// RulesKey returns the key called name as the rules section finds it, as its key texts, private then public: in
// its own keys, then in the vector files' keys (VectorKey). Every one is derived by the vector files' rule, so it
// fails the test unless the texts listed under name are the ones that rule derives. An entry with no priv, such as
// shop-policy-mldsa44, is not a key of the file's own: a test reads its pub with RulesPub.
func RulesKey(t testing.TB, name string) (priv, pub string) {
	t.Helper()
	keys := Rules(t).Get("keys")
	if !keys.Has(name) {
		return VectorKey(t, name)
	}
	_, wantPriv, wantPub := derivedKey(name)
	checkKey(t, "the rules' keys", keys.Get(name), name, wantPriv, wantPub)
	return wantPriv, wantPub
}

// RulesPub returns the public key text the rules section lists under name, in its own keys and then in the vector
// files': the one member every entry has, whether or not it is a key of the file's own.
func RulesPub(t testing.TB, name string) string {
	t.Helper()
	keys := Rules(t).Get("keys")
	if keys.Has(name) {
		return keys.Get(name).Get("pub").Str()
	}
	_, pub := VectorKey(t, name)
	return pub
}

// Material is one organisation's policy material in the rules section, each file as its exact text.
type Material struct {
	// PolicyKey names the organisation's policy key, for RulesKey.
	PolicyKey string
	// Root and Keyring are the text of its signed root and signed keyring, as their files hold them.
	Root, Keyring []byte
	// Proofs are the proofs of its routes, in file order.
	Proofs []RouteProof
	// Entry is a partner's entry service, or "" for an organisation that is no partner.
	Entry string
	// ReplyCert is the text of a partner's reply certificate, or nil.
	ReplyCert []byte
}

// RouteProof is one route's proof, as its text.
type RouteProof struct {
	Route string
	Text  []byte
}

// RulesMaterial returns the material called name, from the rules section paztporthttp's tests read.
func RulesMaterial(t testing.TB, name string) Material {
	t.Helper()
	return RulesMaterialIn(t, rulesFile, name)
}

// RulesMaterialIn returns the material called name from the rules section of the vector file file, such as
// http-v5.json.
func RulesMaterialIn(t testing.TB, file, name string) Material {
	t.Helper()
	m := Load(t, file).Get("rules").Get("material").Get(name)
	out := Material{
		PolicyKey: m.Get("policyKey").Str(),
		Root:      m.Get("root").Raw(),
		Keyring:   m.Get("keyring").Raw(),
	}
	proofs := m.Get("proofs")
	for _, route := range proofs.Names() {
		out.Proofs = append(out.Proofs, RouteProof{Route: route, Text: proofs.Get(route).Raw()})
	}
	if m.Has("entry") {
		out.Entry = m.Get("entry").Str()
	}
	if m.Has("replyCert") {
		out.ReplyCert = m.Get("replyCert").Raw()
	}
	return out
}

// RulesPeer returns the client certificate called name, as DER, and the address it connects from.
func RulesPeer(t testing.TB, name string) (der []byte, remoteAddr string) {
	t.Helper()
	p := Rules(t).Get("peers").Get(name)
	return p.Get("certificate").Hex(), p.Get("remoteAddr").Str()
}

// RulesHandshakeBody returns the body a step posts for the handshake request called name: its JCS bytes.
func RulesHandshakeBody(t testing.TB, name string) []byte {
	t.Helper()
	return Rules(t).Get("handshakeBodies").Get(name).Hex()
}
