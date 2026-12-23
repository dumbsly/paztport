// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"crypto/rand"
	"crypto/sha256"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
)

// nonceSize is the length of each side's nonce, in bytes.
const nonceSize = 16

// idDomain is the session id's fixed domain byte.
const idDomain = 0x02

// NewNonce returns 16 fresh random bytes, as base64url: a nonce for one handshake.
func NewNonce() string {
	b := make([]byte, nonceSize)
	rand.Read(b) // crypto/rand.Read never returns an error: it fills b or ends the program.
	return b64.Encode(b)
}

// OpensSession reports whether a request read by ParseRequest may open a session at all (sessions.md, The
// request): its nonce is 16 bytes, and its client root's sig, when it has a root, is canonical base64url, so
// that there are bytes to hash and the session has an id. A server answers a request that fails this with an
// error other than Method not found, over HTTP 400 NO_SESSION, and leaves its current session, if any, in place.
// It is false too for a policy key and keyring with no canonical bytes, which have no id either: text that is
// not UTF-8, which ParseRequest never returns and only a Request built in code can hold.
//
// The length of the root's sig is not looked at: an empty one and one of 63 bytes open a session. A sig of the
// wrong length for its key's suite is a signature that does not verify, so Status opens that session unsafe.
func OpensSession(req Request) bool {
	nonce, err := b64.Decode(req.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return false
	}
	if _, ok := rootSig(req.ClientRoot); !ok {
		return false
	}
	_, ok := keysHash(req.ClientPolicyKey, req.ClientKeyring)
	return ok
}

// DeriveID returns the session id, which binds both roots, both nonces and the client's policy key and
// keyring (sessions.md, The session id):
//
//	b64url(SHA-256(0x02 || flags || SHA-256(clientRootSig) || SHA-256(serverRootSig) ||
//	               clientNonce || serverNonce || keysHash))
//
// where flags is 0x01 when the client root is present plus 0x02 when the server root is, and keysHash is
// SHA-256(JCS({"clientKeyring": clientKeyring, "clientPolicyKey": clientPolicyKey})). A nil root signature
// means that side's root is absent, and its hash is left out; any other, an empty one included, is a present
// root's decoded sig, of any length: the id takes its hash, so every part has a fixed length whatever suite the
// root's key is in. It returns false, and no id, unless each nonce is 16 bytes and the policy key and keyring
// have canonical bytes. It takes the parts decoded; ID takes a handshake's messages.
func DeriveID(clientRootSig, serverRootSig, clientNonce, serverNonce []byte, clientPolicyKey string,
	clientKeyring map[string]string) (string, bool) {
	digest, ok := keysHash(clientPolicyKey, clientKeyring)
	if !ok || len(clientNonce) != nonceSize || len(serverNonce) != nonceSize {
		return "", false
	}
	var flags byte
	if clientRootSig != nil {
		flags |= 0x01
	}
	if serverRootSig != nil {
		flags |= 0x02
	}
	h := sha256.New()
	h.Write([]byte{idDomain, flags})
	for _, sig := range [][]byte{clientRootSig, serverRootSig} {
		if sig != nil {
			sum := sha256.Sum256(sig)
			h.Write(sum[:])
		}
	}
	h.Write(clientNonce)
	h.Write(serverNonce)
	h.Write(digest)
	return b64.Encode(h.Sum(nil)), true
}

// ID returns the session id of a handshake of req and a reply with serverRoot, the server's root or nil
// for none, and serverNonce, as base64url: DeriveID over the request's and the reply's members as they
// travel. A root whose sig is not canonical base64url is still a present root with no bytes to hash, so the
// handshake has no id, never the id of one without that root. A server fills its reply's Sess with it, and a
// client checks the reply's Sess against it. It returns false, and no id, for such a root and where DeriveID
// does.
func ID(req Request, serverRoot *policy.Root, serverNonce string) (string, bool) {
	clientSig, ok := rootSig(req.ClientRoot)
	if !ok {
		return "", false
	}
	serverSig, ok := rootSig(serverRoot)
	if !ok {
		return "", false
	}
	// A nonce that does not decode is no bytes, which DeriveID refuses as it refuses any length but 16.
	clientNonce, _ := b64.Decode(req.Nonce)
	nonce, _ := b64.Decode(serverNonce)
	return DeriveID(clientSig, serverSig, clientNonce, nonce, req.ClientPolicyKey, req.ClientKeyring)
}

// rootSig returns root's decoded sig, nil when there is no root, and false when a present root's sig is not
// canonical base64url. A present root's sig is never nil, even when it is empty, so that DeriveID never takes
// the root as absent.
func rootSig(root *policy.Root) ([]byte, bool) {
	if root == nil {
		return nil, true
	}
	sig, err := b64.Decode(root.Sig)
	if err != nil {
		return nil, false
	}
	return append([]byte{}, sig...), true
}

// keysHash returns SHA-256 of the canonical bytes of {clientKeyring, clientPolicyKey}, and false when they
// have none.
func keysHash(clientPolicyKey string, clientKeyring map[string]string) ([]byte, bool) {
	b, err := json.Wire(json.Obj(
		json.Member{Name: "clientPolicyKey", Value: json.S(clientPolicyKey)},
		json.Member{Name: "clientKeyring", Value: stringMap(clientKeyring)},
	))
	if err != nil {
		return nil, false
	}
	h := sha256.Sum256(b)
	return h[:], true
}
