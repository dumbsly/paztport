// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package session

import (
	"slices"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
)

// Check is the outcome of the client's check of a reply: the first of its checks that fails, or the
// session's status.
//
// Every outcome but Attested, Unsafe and ExtensionRequired means the server may have opened an attested
// session the client can't use, so the client replaces it: it sends the same request again with no client
// root and a fresh nonce, and trusts the reply to that either way. ExtensionRequired is not replaced: the
// reply was sound, and the replacement would only be an unsafe session with a server known not to act on
// the extension. What a client with a requirement does after each outcome is Requirement.CallsAfter's.
type Check string

// The outcomes: the session's status when every check holds, then each check's failure, in the order the
// checks run.
const (
	// Attested: the reply is genuine and the server attested the session.
	Attested Check = "ATTESTED"
	// Unsafe: the reply is genuine and the server opened an unsafe session.
	Unsafe Check = "UNSAFE"
	// MalformedReply: the reply does not read.
	MalformedReply Check = "MALFORMED_REPLY"
	// PinMismatch: the reply names a policy key other than the one the client pinned.
	PinMismatch Check = "PIN_MISMATCH"
	// BadSignature: the reply's signature, a root, the session id, or the server's material at the time
	// judged failed.
	BadSignature Check = "BAD_SIGNATURE"
	// ExtensionRequired: the reply is genuine and attested, and does not list an extension the client requires
	// of the server. The client does not replace the session, and makes no call in it unless its requirement's
	// switch lets it continue (Requirement.CallsAfter).
	ExtensionRequired Check = "EXTENSION_REQUIRED"
)

// CheckReply is the client's live check of reply, the bytes it received, against the request req it sent,
// the server policy key pin it pinned, the server's entry service serverEntry from its own configuration
// (never from the reply), its clock's now and what it requires of the server, need. In order, the first
// failure is the outcome:
//
//  1. the reply reads, by ParseReply (MalformedReply);
//  2. it names pin as its policy key (PinMismatch);
//  3. its signature verifies under the key its form names: in the entry-key form the certificate's key,
//     once the keyring and the certificate verify under pin, the certificate is for serverEntry and names
//     the key the keyring holds for it, and both are current at now; in the policy-key form pin itself,
//     when the reply has no keyring window either. Then the server's root, when there is one, verifies
//     under pin and is current at now; an "attested" reply has both roots; and, whatever the status, sess
//     is the session id the client derives from req and the reply (BadSignature). A server root whose sig is
//     not canonical base64url gives no session id, so the reply fails here; the length of that sig is not
//     checked on its own, since one of the wrong length does not verify. Nothing verifies under a pin, or a
//     certified entry key, that the client cannot use;
//  4. the reply's status: Attested or Unsafe;
//  5. only where step 4 gives Attested, the reply lists every extension need requires (ExtensionRequired),
//     so that no earlier outcome is hidden by it.
//
// The form is told by which members are present, never by which key verifies, so a reply stripped of its
// certificate, or given one, can't pass under whichever key signed it. The server's material is judged at
// now whatever the reply's status, so a server whose root or keyring has expired is BadSignature, and the
// client takes its replacement path; and an unsafe reply is bound to req as an attested one is. CheckReply
// never panics.
func CheckReply(reply []byte, req Request, pin, serverEntry string, now int64, need Requirement) Check {
	check, _ := CheckAndReadReply(reply, req, pin, serverEntry, now, need)
	return check
}

// CheckAndReadReply is CheckReply, also returning the reply it read: the zero Reply where step 1 refused it, and
// otherwise the reply as ParseReply reads it, whatever the outcome. A client that goes on to read the reply, its
// session id and the extensions it lists, reads them from here, so that the reply it reads is the reply it
// checked. CheckAndReadReply never panics.
func CheckAndReadReply(reply []byte, req Request, pin, serverEntry string, now int64, need Requirement) (Check, Reply) {
	r, check := checkSteps(reply, req, pin, serverEntry, now)
	if check != Attested {
		return check, r
	}
	// Step 5 (sessions.md, The client's check of the reply).
	for _, name := range need.extensions {
		if !slices.Contains(r.Extensions, name) {
			return ExtensionRequired, r
		}
	}
	return Attested, r
}

// checkSteps is steps 1 to 4 of the client's check (see CheckReply), with the reply read where step 1
// passed. Step 5 reads the client's live configuration, which a recorded handshake does not hold, so
// AttestedOffline runs only these.
func checkSteps(reply []byte, req Request, pin, serverEntry string, now int64) (Reply, Check) {
	r, err := ParseReply(reply)
	if err != nil {
		return Reply{}, MalformedReply
	}
	if r.ServerPolicyKey != pin {
		return r, PinMismatch
	}
	if !serverSignaturesVerify(r, pin, serverEntry) || !serverCurrent(r, now) {
		return r, BadSignature
	}
	isAttested := r.Status == StatusAttested
	if isAttested && (r.ServerRoot == nil || req.ClientRoot == nil) {
		return r, BadSignature
	}
	if sess, ok := ID(req, r.ServerRoot, r.Nonce); !ok || sess != r.Sess {
		return r, BadSignature
	}
	if isAttested {
		return r, Attested
	}
	return r, Unsafe
}

// serverSignaturesVerify reports whether the server's signatures on reply r verify, judged at no time: r
// names pin as its policy key, its sig verifies under the key its form names (replySigner, which checks
// the keyring's and the certificate's signatures in the entry-key form), and its root, when there is one,
// verifies under pin over its own notAfter. Only then does a window r holds count.
func serverSignaturesVerify(r Reply, pin, serverEntry string) bool {
	if r.ServerPolicyKey != pin {
		return false
	}
	signer, ok := replySigner(r, pin, serverEntry)
	return ok && signedBy(r, signer) && (r.ServerRoot == nil || r.ServerRoot.Verifies(pin))
}

// serverCurrent reports whether the server's material in reply r is current at now: its root, its
// certificate and its keyring, each when r holds it, the keyring when r holds both its signature and its
// window. Which of them a reply must hold is serverSignaturesVerify's to judge.
func serverCurrent(r Reply, now int64) bool {
	rootCurrent := r.ServerRoot == nil || r.ServerRoot.Current(now)
	certCurrent := r.ServerReplyCert == nil || r.ServerReplyCert.Current(now)
	hasKeyring := r.ServerKeyringSig != nil && r.ServerKeyringNotAfter != nil
	return rootCurrent && certCurrent && (!hasKeyring || serverKeyring(r).Current(now))
}

// serverKeyring returns the keyring an entry-key reply r presents, with the window its signature was made
// over. r holds both the keyring's signature and its window: a reply that reads holds the signature only
// beside the window.
func serverKeyring(r Reply) policy.KeyringFile {
	return policy.KeyringFile{
		Services: r.ServerKeyring,
		Policy:   r.ServerPolicyKey,
		Sig:      *r.ServerKeyringSig,
		NotAfter: *r.ServerKeyringNotAfter,
	}
}

// replySigner returns the key reply r's sig must verify under, by that key's suite, and false when no key may. The policy-key
// form, with neither the keyring's signature nor a certificate, names the pin, unless the reply has a
// keyring window, which nothing would vouch for there. The entry-key form names the certificate's key,
// and only when both members are present, the keyring and the certificate verify under the pin, and the
// certificate is for serverEntry and names the key the keyring holds for it. The keyring's signature is
// checked over the reply's own window, so a window moved in transit fails it before the window is judged.
// It says nothing about time: serverCurrent judges the certificate and the keyring at the time judged. A pin
// that is not a key text names no key; one the client cannot use is returned, and verifies nothing.
func replySigner(r Reply, pin, serverEntry string) (keys.Public, bool) {
	hasRingSig, hasCert := r.ServerKeyringSig != nil, r.ServerReplyCert != nil
	if !hasRingSig && !hasCert {
		if r.ServerKeyringNotAfter != nil {
			return keys.Public{}, false
		}
		pinKey, err := keys.ParsePublic(pin)
		return pinKey, err == nil
	}
	if !hasRingSig || !hasCert {
		return keys.Public{}, false
	}
	cert := *r.ServerReplyCert
	entryKey, listed := r.ServerKeyring[serverEntry]
	if !serverKeyring(r).Verifies(pin) || !cert.Verifies(pin) || cert.Svc != serverEntry || !listed ||
		entryKey != cert.Key {
		return keys.Public{}, false
	}
	key, err := keys.ParsePublic(cert.Key)
	return key, err == nil
}

// signedBy reports whether r's sig, canonical base64url, is key's signature, by its suite, over the reply
// without its sig.
func signedBy(r Reply, key keys.Public) bool {
	body, err := r.wire(false)
	if err != nil {
		return false
	}
	sig, err := b64.Decode(r.Sig)
	return err == nil && keys.Verify(key, replyPrefix, body, sig)
}

// AttestedOffline reports whether a recorded handshake opened an attested session, judged at at, the time
// of the record being judged (a call's last stamp's ts, which the client signed), never a time read from
// the handshake record, which anyone holding it can edit. The reply, as recorded, must pass steps 1 to 4 of
// CheckReply at at as Attested, against the recorded pin and the server's entry service from the verifier's
// own configuration; and the client's root and keyring must verify under its policy key and be current at
// at. Step 5 reads the client's live configuration, which a record does not hold, so the extensions the reply
// lists do not decide it.
//
// There is no client pin offline: the server's signed "attested" reply, whose session id binds the
// client's policy key and keyring, is its statement that it pinned them. AttestedOffline never panics.
func AttestedOffline(reply []byte, req Request, pin, serverEntry string, at int64) bool {
	if _, check := checkSteps(reply, req, pin, serverEntry, at); check != Attested {
		return false
	}
	// An attested reply has passed with both roots present.
	ring := req.KeyringFile()
	return ring.Verifies(req.ClientPolicyKey) && req.ClientRoot.Verifies(req.ClientPolicyKey) &&
		req.ClientRoot.Current(at) && ring.Current(at)
}

// ResponseNotAfterOffline returns the policyNotAfter a response recorded under a recorded handshake's
// reply is checked with (verification.md, Offline verification): the earlier of the server root's notAfter
// and, in the entry-key form, the server keyring's, once the server's signatures over them verify, judged
// at no time. The reply must read and verify against pin, the server policy key the client pinned, and
// serverEntry, the server's entry service from the verifier's own configuration, and its root must verify
// under pin. Whether the session is attested, and the client's side of the handshake, do not decide it.
// The reply's status and session id are checked against no request, so a limit is not an attestation:
// AttestedOffline judges that. It returns false for a reply that does not read, has no server root, or
// whose signatures do not verify, and a response relying on it is then POLICY_EXPIRED, which the caller
// reports itself, since verify.Config has no empty window. ResponseNotAfterOffline never panics.
func ResponseNotAfterOffline(reply []byte, pin, serverEntry string) (int64, bool) {
	r, err := ParseReply(reply)
	if err != nil || r.ServerRoot == nil || !serverSignaturesVerify(r, pin, serverEntry) {
		return 0, false
	}
	if r.ServerKeyringSig != nil {
		return min(r.ServerRoot.NotAfter, *r.ServerKeyringNotAfter), true
	}
	return r.ServerRoot.NotAfter, true
}
