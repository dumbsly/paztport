// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package policy

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
)

// saltSize is the length of every leaf's salt. A leaf hashes salt || route with no separator, so a longer
// salt could take in the start of a route and prove another one.
const saltSize = 16

// Proof is a route's membership proof, the spec's proof object (wire.md, Proof object): the salt of its leaf and
// the sibling hashes from the leaf's level up to the level below the root, each as the base64url text the object
// holds. A caller sends it with the request whose route it proves, in a token of its canonical bytes, and its
// stamp commits to those bytes ([CommitProof]).
//
// A Proof holds text, not decoded bytes, because a proof that a verifier receives reads on its shape alone:
// its salt and siblings are decoded, and held to their lengths, only when the route is judged ([Proof.Verify]).
// So a proof read from the wire writes back to exactly the bytes it was read from. Copies of a Proof share
// Siblings, as do the proofs a ProofBundle hands out; treat it as read-only.
type Proof struct {
	// LeafSalt is the leaf's salt, 16 bytes, as base64url.
	LeafSalt string
	// Siblings are the hashes beside the working hash, one for each level from the leaf up, each 32 bytes as
	// base64url.
	Siblings []string
	// Dirs holds one letter for each sibling: 'L' when the working hash is the left input at that level,
	// 'R' when it is the right.
	Dirs string
	// RootID labels the tree the proof is for.
	RootID string
}

var (
	proofMembers = []string{"dirs", "leafSalt", "rootId", "siblings"}
	errDirs      = errors.New(`the member "dirs" is not one "L" or "R" for each sibling`)
)

// ReadProof reads a proof from its token, the base64url of its wire bytes, as ParseProof reads the bytes.
func ReadProof(tok string) (Proof, error) {
	v, err := json.ReadToken(tok)
	if err == nil {
		var p Proof
		if p, err = proofFromValue(v); err == nil {
			return p, nil
		}
	}
	return Proof{}, malformed("proof", err)
}

// ParseProof reads a proof from its wire bytes, its canonical bytes, as a verifier reads one it received: step 1
// of the spec's proof checks and no more. The bytes hold an object of exactly the strings dirs, leafSalt and
// rootId and siblings, an array of strings, and dirs holds one 'L' or 'R' for each sibling. A proof that reads
// may still prove nothing: a salt or a sibling of another length, or one that is not base64url, reads, and
// [Proof.Verify] refuses it. A proof that does not read is no proof received.
func ParseProof(wire []byte) (Proof, error) {
	return parseWire(wire, "proof", proofFromValue)
}

// proofFromValue reads a proof's members by step 1 of the proof checks.
func proofFromValue(v json.Value) (Proof, error) {
	if err := json.Exactly(v, proofMembers, nil); err != nil {
		return Proof{}, err
	}
	salt, err := json.String(v, "leafSalt")
	if err != nil {
		return Proof{}, err
	}
	field, _ := json.Field(v, "siblings")
	if field.Kind() != json.KindArray {
		return Proof{}, errors.New(`the member "siblings" is not an array`)
	}
	items := field.Items()
	siblings := make([]string, len(items))
	for i, item := range items {
		if item.Kind() != json.KindString {
			return Proof{}, errors.New(`the member "siblings" holds a value that is not a string`)
		}
		siblings[i] = item.Str()
	}
	dirs, err := json.String(v, "dirs")
	if err != nil {
		return Proof{}, err
	}
	if !validDirs(dirs, len(siblings)) {
		return Proof{}, errDirs
	}
	rootID, err := json.String(v, "rootId")
	if err != nil {
		return Proof{}, err
	}
	return Proof{LeafSalt: salt, Siblings: siblings, Dirs: dirs, RootID: rootID}, nil
}

// sizes is step 3 of the proof checks, which needs no root, so a proof bundle's reader holds each proof to it
// beside step 1: the salt decodes to exactly 16 bytes and each sibling to exactly 32. It returns them decoded.
func (p Proof) sizes() (salt []byte, siblings [][]byte, err error) {
	salt, err = b64.Decode(p.LeafSalt)
	if err != nil || len(salt) != saltSize {
		return nil, nil, errors.New(`the member "leafSalt" is not 16 bytes of canonical base64url`)
	}
	siblings = make([][]byte, len(p.Siblings))
	for i, text := range p.Siblings {
		s, err := b64.Decode(text)
		if err != nil || len(s) != sha256.Size {
			return nil, nil, errors.New(`the member "siblings" holds a value that is not 32 bytes of canonical base64url`)
		}
		siblings[i] = s
	}
	return salt, siblings, nil
}

// Verify reports whether p proves route against root, the bytes of the root a verifier pins: steps 3 to 5 of
// the proof checks. The salt decodes to 16 bytes and each sibling to 32; from the leaf of route under the salt,
// each level hashes the working hash with its sibling, on the side dirs gives; and the last hash is root. Any
// fault in p is false, never a panic, so a proof built by hand is held to the reader's rules. Choosing the
// pinned root by p.RootID is the caller's.
func (p Proof) Verify(route string, root []byte) bool {
	if !validDirs(p.Dirs, len(p.Siblings)) {
		return false
	}
	salt, siblings, err := p.sizes()
	if err != nil {
		return false
	}
	w, err := LeafHash(salt, route)
	if err != nil {
		return false
	}
	for i, sibling := range siblings {
		if p.Dirs[i] == 'L' {
			w = NodeHash(w, sibling)
		} else {
			w = NodeHash(sibling, w)
		}
	}
	return bytes.Equal(w, root)
}

// Token returns p's token, the base64url of its canonical bytes, as it travels in a header.
func (p Proof) Token() (string, error) {
	b, err := p.Wire()
	if err != nil {
		return "", err
	}
	return b64.Encode(b), nil
}

// Wire returns p's wire bytes, its canonical bytes: the JCS bytes of the proof object, which are what a stamp
// commits to. It refuses a proof no verifier would read, one whose Dirs is not one 'L' or 'R' for each sibling,
// so that nothing is sent, or committed to, that its receiver would take for no proof.
func (p Proof) Wire() ([]byte, error) {
	if !validDirs(p.Dirs, len(p.Siblings)) {
		return nil, fmt.Errorf("paztport policy: the proof can't be written: %w", errDirs)
	}
	return wire("proof", p.value())
}

// CommitProof returns the commitment a stamp's proof member holds to the route proof its signer sends with it
// (wire.md, The proof commitment): "" for nil, no proof sent, and otherwise b64url(SHA-256(JCS(proof object))),
// the form of a block's commitment. The bytes hashed are [Proof.Wire]'s, the bytes [Proof.Token] sends, so a
// signer commits to exactly the proof it sends, and a proof a verifier read commits to exactly the bytes
// received. It is the one place the commitment is computed: every writer of a stamp and check 8b call it. It
// refuses a proof Wire refuses.
func CommitProof(p *Proof) (string, error) {
	if p == nil {
		return "", nil
	}
	b, err := p.Wire()
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return b64.Encode(h[:]), nil
}

func (p Proof) value() json.Value {
	siblings := make([]json.Value, len(p.Siblings))
	for i, s := range p.Siblings {
		siblings[i] = json.S(s)
	}
	return json.Obj(
		json.Member{Name: "dirs", Value: json.S(p.Dirs)},
		json.Member{Name: "leafSalt", Value: json.S(p.LeafSalt)},
		json.Member{Name: "rootId", Value: json.S(p.RootID)},
		json.Member{Name: "siblings", Value: json.Arr(siblings...)},
	)
}

// validDirs reports whether dirs is n letters, each 'L' or 'R'.
func validDirs(dirs string, n int) bool {
	if len(dirs) != n {
		return false
	}
	for i := range len(dirs) {
		if dirs[i] != 'L' && dirs[i] != 'R' {
			return false
		}
	}
	return true
}
