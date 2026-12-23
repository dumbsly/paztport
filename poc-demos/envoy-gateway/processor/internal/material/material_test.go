// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package material_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"

	"github.com/dumbsly/paztport/poc-demos/envoy-gateway/processor/internal/material"
	"github.com/dumbsly/paztport/poc-demos/envoy-gateway/processor/internal/material/materialtest"
	"github.com/dumbsly/paztport/poc-demos/envoy-gateway/processor/internal/routes"
)

// checks are the errors Load and Ready give, one for each check.
var checks = []error{
	material.ErrKey, material.ErrPin, material.ErrKeyring, material.ErrKeyringPin, material.ErrKeyringExpired,
	material.ErrRoot, material.ErrRootPin, material.ErrRootExpired, material.ErrEdgeKey, material.ErrBundle,
	material.ErrBundleService, material.ErrBundleRoot, material.ErrRoutes, material.ErrNoProof,
	material.ErrProof, material.ErrExpired,
}

// loadFails loads m's material at materialtest.Now and fails the test unless it is refused with want,
// and with no other check's error.
func loadFails(t *testing.T, m *materialtest.Material, want error) {
	t.Helper()
	s, err := material.Load(m.Config, func() int64 { return materialtest.Now })
	if s != nil || err == nil {
		t.Fatalf("Load = %v, %v, want the error %q", s, err, want)
	}
	for _, e := range checks {
		if got := errors.Is(err, e); got != (e == want) {
			t.Errorf("errors.Is(%q, %q) = %t", err, e, got)
		}
	}
}

// otherKey returns a new Ed25519 private key.
func otherKey(t *testing.T) keys.Private {
	t.Helper()
	return materialtest.GenKey(t)
}

// TestLoadAcceptsCompleteMaterial loads current material whose every check holds, and gives back the
// key, bundle and routes it checked.
func TestLoadAcceptsCompleteMaterial(t *testing.T) {
	m := materialtest.New(t)
	s := m.Load(t)
	if s.Key().IsZero() || s.Key().Text() != m.EdgeKey.Text() {
		t.Error("Key is not the edge's key")
	}
	if b := s.Bundle(); b.Service != "edge" || b.RootID != materialtest.RootID || len(b.Proofs) != 1 {
		t.Errorf("Bundle = %+v", b)
	}
	if rcv, ok := s.Routes().Receiver("shop", "orders"); !ok || rcv != "orders" {
		t.Errorf("Routes maps shop/orders to %q, %t", rcv, ok)
	}
	if err := s.Ready(materialtest.Now); err != nil {
		t.Errorf("Ready at load = %v", err)
	}
}

// TestReadyRefusesOnceMaterialExpires is ready up to and including the earliest notAfter, and from the
// next millisecond refuses with ErrExpired; TimeLeft counts down to it, and below zero after.
func TestReadyRefusesOnceMaterialExpires(t *testing.T) {
	m := materialtest.New(t)
	// The root lasts an hour; the keyring two.
	m.WriteKeyring(t, m.Services(), materialtest.Now+2*materialtest.Lifetime, m.PolicyKey)
	s := m.Load(t)
	end := materialtest.Now + materialtest.Lifetime
	if err := s.Ready(end); err != nil {
		t.Errorf("Ready at the root's notAfter = %v", err)
	}
	if err := s.Ready(end + 1); !errors.Is(err, material.ErrExpired) {
		t.Errorf("Ready past the root's notAfter = %v, want ErrExpired", err)
	}
	if got := s.TimeLeft(materialtest.Now); got != time.Hour {
		t.Errorf("TimeLeft at load = %v, want 1h, the root's", got)
	}
	if got := s.TimeLeft(end + 1000); got != -time.Second {
		t.Errorf("TimeLeft a second past = %v, want -1s", got)
	}
}

// TestTimeLeftHoldsAtTheLongestDuration gives the longest Duration for material whose notAfter is the
// last protocol integer, which in nanoseconds would not fit one.
func TestTimeLeftHoldsAtTheLongestDuration(t *testing.T) {
	const last = 1<<53 - 1
	m := materialtest.New(t)
	m.WriteKeyring(t, m.Services(), last, m.PolicyKey)
	root, err := m.Root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m.WriteRoot(t, root, materialtest.RootID, last, m.PolicyKey)
	if got := m.Load(t).TimeLeft(materialtest.Now); got != math.MaxInt64 {
		t.Fatalf("TimeLeft = %v, want the longest Duration", got)
	}
}

// TestLoadRefusesAKeyThatDoesNotLoad refuses a key file that is missing or holds no private key.
func TestLoadRefusesAKeyThatDoesNotLoad(t *testing.T) {
	m := materialtest.New(t)
	m.WriteFile(t, m.Config.KeyPath, m.Pin+"\n")
	loadFails(t, m, material.ErrKey)
	m.Config.KeyPath = filepath.Join(m.Dir, "absent.key")
	loadFails(t, m, material.ErrKey)
}

// TestLoadRefusesAPinThatDoesNotLoad refuses a missing pin file.
func TestLoadRefusesAPinThatDoesNotLoad(t *testing.T) {
	m := materialtest.New(t)
	m.Config.PinPath = filepath.Join(m.Dir, "absent.pub")
	loadFails(t, m, material.ErrPin)
}

// bare returns the base64url of key text s, the part after its suite name: what a key file of an earlier wire
// version held, and what a refusal that dropped only the suite name would still quote.
func bare(t *testing.T, s string) string {
	t.Helper()
	_, encoded, ok := strings.Cut(s, ".")
	if !ok || encoded == "" {
		t.Fatal("the text has no suite name to cut")
	}
	return encoded
}

// TestLoadRefusesKeyFilesOfAnEarlierWireVersion stops the start over a key file or a pin whose key names no
// signature suite, as an earlier wire version wrote it. Each case is the complete material with that one file
// rewritten, and the refusal names the file, says the keys are to be made again, and quotes nothing of it.
func TestLoadRefusesKeyFilesOfAnEarlierWireVersion(t *testing.T) {
	for _, tc := range []struct {
		name string
		path func(*materialtest.Material) string
		text func(*materialtest.Material) string
		want error
	}{
		{"edge.key", func(m *materialtest.Material) string { return m.Config.KeyPath },
			func(m *materialtest.Material) string { return bare(t, m.EdgeKey.Text()) }, material.ErrKey},
		{"policy.pub", func(m *materialtest.Material) string { return m.Config.PinPath },
			func(m *materialtest.Material) string { return bare(t, m.Pin) }, material.ErrPin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := materialtest.New(t)
			if _, err := material.Load(m.Config, func() int64 { return materialtest.Now }); err != nil {
				t.Fatalf("the material the case edits does not load: %v", err)
			}
			m.WriteFile(t, tc.path(m), tc.text(m)+"\n")
			_, err := material.Load(m.Config, func() int64 { return materialtest.Now })
			if !errors.Is(err, tc.want) {
				t.Fatalf("Load = %v, want %v", err, tc.want)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.path(m)) || !strings.Contains(msg, "earlier wire version") ||
				!strings.Contains(msg, "make new keys") {
				t.Errorf("the refusal %q does not name the file and say to make new keys", msg)
			}
			for _, secret := range []string{bare(t, m.EdgeKey.Text()), bare(t, m.Pin), "MC4CAQAw", "MCow"} {
				if strings.Contains(msg, secret) {
					t.Errorf("the refusal quotes the file: %q", msg)
				}
			}
		})
	}
}

// TestLoadRefusesKeysItCannotUse stops the start over an edge key or a pin that is a key text the SDK cannot
// use: in a suite it does not implement, or holding bytes that are not a key of its suite. The refusal names
// the file and quotes nothing of it.
func TestLoadRefusesKeysItCannotUse(t *testing.T) {
	relabel := func(s string) string { return "mldsa44." + bare(t, s) }
	for _, tc := range []struct {
		name string
		path func(*materialtest.Material) string
		text func(*materialtest.Material) string
		want error
	}{
		{"an edge key in a suite not implemented", func(m *materialtest.Material) string { return m.Config.KeyPath },
			func(m *materialtest.Material) string { return relabel(m.EdgeKey.Text()) }, material.ErrKey},
		{"a pin in a suite not implemented", func(m *materialtest.Material) string { return m.Config.PinPath },
			func(m *materialtest.Material) string { return relabel(m.Pin) }, material.ErrPinUnusable},
		{"a pin whose bytes are not a key", func(m *materialtest.Material) string { return m.Config.PinPath },
			func(m *materialtest.Material) string { return m.Pin[:len(m.Pin)-2] + "g" }, material.ErrPinUnusable},
		{"a private key where the pin belongs", func(m *materialtest.Material) string { return m.Config.PinPath },
			func(m *materialtest.Material) string { return m.PolicyKey.Text() }, material.ErrPinUnusable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := materialtest.New(t)
			m.WriteFile(t, tc.path(m), tc.text(m)+"\n")
			_, err := material.Load(m.Config, func() int64 { return materialtest.Now })
			if !errors.Is(err, tc.want) {
				t.Fatalf("Load = %v, want %v", err, tc.want)
			}
			msg := err.Error()
			if !strings.Contains(msg, tc.path(m)) {
				t.Errorf("the refusal %q does not name the file", msg)
			}
			for _, secret := range []string{bare(t, m.EdgeKey.Text()), bare(t, m.Pin), bare(t, m.PolicyKey.Text()),
				"MC4CAQAw", "MCow"} {
				if strings.Contains(msg, secret) {
					t.Errorf("the refusal quotes the file: %q", msg)
				}
			}
		})
	}
}

// TestTheEdgesOwnKeyIsComparedAsKeyText refuses a keyring that holds the edge key's bytes under another suite's
// name: the same bytes under two suites are two keys, so the keyring does not hold the edge's key.
func TestTheEdgesOwnKeyIsComparedAsKeyText(t *testing.T) {
	m := materialtest.New(t)
	services := m.Services()
	services["edge"] = "mldsa44." + bare(t, services["edge"])
	m.WriteKeyring(t, services, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
	loadFails(t, m, material.ErrEdgeKey)
}

// TestLoadRefusesAKeyringThatDoesNotLoad refuses a keyring file that is malformed or missing, and no
// keyring file at all.
func TestLoadRefusesAKeyringThatDoesNotLoad(t *testing.T) {
	m := materialtest.New(t)
	m.WriteFile(t, m.Config.KeyringPaths[0], "{}\n")
	loadFails(t, m, material.ErrKeyring)
	m.Config.KeyringPaths = []string{filepath.Join(m.Dir, "absent.json")}
	loadFails(t, m, material.ErrKeyring)
	m.Config.KeyringPaths = nil
	loadFails(t, m, material.ErrKeyring)
}

// TestLoadRefusesAKeyringOfAnEarlierWireVersion stops the start over a keyring whose edge key names no signature
// suite, as an earlier wire version wrote it: the keyring is the file most easily left behind when keys are made
// again. The refusal names the file, says the keys are to be made again, and quotes nothing of it.
func TestLoadRefusesAKeyringOfAnEarlierWireVersion(t *testing.T) {
	m := materialtest.New(t)
	path := m.Config.KeyringPaths[0]
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	edge := m.EdgeKey.Public().Text()
	if strings.Count(string(text), `"`+edge+`"`) != 1 {
		t.Fatal("the keyring does not hold the edge's key once")
	}
	m.WriteFile(t, path, strings.Replace(string(text), `"`+edge+`"`, `"`+bare(t, edge)+`"`, 1))
	_, err = material.Load(m.Config, func() int64 { return materialtest.Now })
	if !errors.Is(err, material.ErrKeyring) {
		t.Fatalf("Load = %v, want %v", err, material.ErrKeyring)
	}
	msg := err.Error()
	if !strings.Contains(msg, path) || !strings.Contains(msg, "earlier wire version") ||
		!strings.Contains(msg, "make new keys") {
		t.Errorf("the refusal %q does not name the file and say to make new keys", msg)
	}
	if strings.Contains(msg, bare(t, edge)) || strings.Contains(msg, "MCow") {
		t.Errorf("the refusal quotes the file: %q", msg)
	}
}

// TestLoadRefusesAKeyringNotSignedUnderThePin refuses a keyring signed by another key.
func TestLoadRefusesAKeyringNotSignedUnderThePin(t *testing.T) {
	m := materialtest.New(t)
	m.WriteKeyring(t, m.Services(), materialtest.Now+materialtest.Lifetime, otherKey(t))
	loadFails(t, m, material.ErrKeyringPin)
}

// TestLoadRefusesAnExpiredKeyring refuses a keyring past its notAfter.
func TestLoadRefusesAnExpiredKeyring(t *testing.T) {
	m := materialtest.New(t)
	m.WriteKeyring(t, m.Services(), materialtest.Now-1, m.PolicyKey)
	loadFails(t, m, material.ErrKeyringExpired)
}

// TestLoadRefusesARootThatDoesNotLoad refuses a root file that is malformed or missing, and no root file
// at all.
func TestLoadRefusesARootThatDoesNotLoad(t *testing.T) {
	m := materialtest.New(t)
	m.WriteFile(t, m.Config.RootPaths[0], "[]\n")
	loadFails(t, m, material.ErrRoot)
	m.Config.RootPaths = []string{filepath.Join(m.Dir, "absent.json")}
	loadFails(t, m, material.ErrRoot)
	m.Config.RootPaths = nil
	loadFails(t, m, material.ErrRoot)
}

// TestLoadRefusesARootNotSignedUnderThePin refuses a root signed by another key.
func TestLoadRefusesARootNotSignedUnderThePin(t *testing.T) {
	m := materialtest.New(t)
	root, err := m.Root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m.WriteRoot(t, root, materialtest.RootID, materialtest.Now+materialtest.Lifetime, otherKey(t))
	loadFails(t, m, material.ErrRootPin)
}

// TestLoadRefusesAnExpiredRoot refuses a root past its notAfter.
func TestLoadRefusesAnExpiredRoot(t *testing.T) {
	m := materialtest.New(t)
	root, err := m.Root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m.WriteRoot(t, root, materialtest.RootID, materialtest.Now-1, m.PolicyKey)
	loadFails(t, m, material.ErrRootExpired)
}

// TestLoadRefusesAKeyringWithAnotherEdgeKey refuses a keyring whose edge key is not the public half of
// the edge's private key, or that names no edge.
func TestLoadRefusesAKeyringWithAnotherEdgeKey(t *testing.T) {
	m := materialtest.New(t)
	services := m.Services()
	services["edge"] = otherKey(t).Public().Text()
	m.WriteKeyring(t, services, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
	loadFails(t, m, material.ErrEdgeKey)
	delete(services, "edge")
	m.WriteKeyring(t, services, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
	loadFails(t, m, material.ErrEdgeKey)
}

// TestLoadAcceptsTwoKeyringsOneHoldingTheKey loads a rollover of the edge's key: the keyring for the key
// it has and the one for the key it had, or will have, each current and verified.
func TestLoadAcceptsTwoKeyringsOneHoldingTheKey(t *testing.T) {
	for _, holderFirst := range []bool{true, false} {
		m := materialtest.New(t)
		other := m.Services()
		other["edge"] = otherKey(t).Public().Text()
		if holderFirst {
			m.AddKeyring(t, other, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
		} else {
			m.WriteKeyring(t, other, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
			m.AddKeyring(t, m.Services(), materialtest.Now+materialtest.Lifetime, m.PolicyKey)
		}
		if _, err := material.Load(m.Config, func() int64 { return materialtest.Now }); err != nil {
			t.Fatalf("holder first %t: Load = %v", holderFirst, err)
		}
	}
}

// TestLoadRefusesTwoKeyringsNeitherHoldingTheKey refuses keyrings none of which holds the edge's key.
func TestLoadRefusesTwoKeyringsNeitherHoldingTheKey(t *testing.T) {
	m := materialtest.New(t)
	other := m.Services()
	other["edge"] = otherKey(t).Public().Text()
	m.WriteKeyring(t, other, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
	delete(other, "edge")
	m.AddKeyring(t, other, materialtest.Now+materialtest.Lifetime, m.PolicyKey)
	loadFails(t, m, material.ErrEdgeKey)
}

// TestLoadStillChecksEveryKeyring refuses a keyring that does not verify, or has expired, though another
// holds the edge's key.
func TestLoadStillChecksEveryKeyring(t *testing.T) {
	m := materialtest.New(t)
	m.AddKeyring(t, m.Services(), materialtest.Now+materialtest.Lifetime, otherKey(t))
	loadFails(t, m, material.ErrKeyringPin)
	m = materialtest.New(t)
	m.AddKeyring(t, m.Services(), materialtest.Now-1, m.PolicyKey)
	loadFails(t, m, material.ErrKeyringExpired)
}

// TestReadyFollowsTheKeyringThatHoldsTheKey stays ready while the latest keyring holding the edge's key
// is current, though an older one, for the key the edge had, expires first; TimeLeft counts to the
// earlier of that keyring's notAfter and the bundle's root's.
func TestReadyFollowsTheKeyringThatHoldsTheKey(t *testing.T) {
	const hour = materialtest.Lifetime
	m := materialtest.New(t)
	old := m.Services()
	old["edge"] = otherKey(t).Public().Text()
	m.WriteKeyring(t, old, materialtest.Now+hour, m.PolicyKey)
	m.AddKeyring(t, m.Services(), materialtest.Now+3*hour, m.PolicyKey)
	root, err := m.Root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m.WriteRoot(t, root, materialtest.RootID, materialtest.Now+4*hour, m.PolicyKey)
	s := m.Load(t)
	if err := s.Ready(materialtest.Now + hour + 1); err != nil {
		t.Errorf("Ready once the old keyring expired = %v", err)
	}
	if got := s.TimeLeft(materialtest.Now); got != 3*time.Hour {
		t.Errorf("TimeLeft = %v, want 3h, the keyring holding the key", got)
	}
	if err := s.Ready(materialtest.Now + 3*hour + 1); !errors.Is(err, material.ErrExpired) {
		t.Errorf("Ready past the keyring holding the key = %v, want ErrExpired", err)
	}

	// Both keyrings hold the key, as in another service's rollover: the later one counts.
	m = materialtest.New(t)
	m.AddKeyring(t, m.Services(), materialtest.Now+2*hour, m.PolicyKey)
	if got := m.Load(t).TimeLeft(materialtest.Now); got != time.Hour {
		t.Errorf("with the root ending first, TimeLeft = %v, want 1h", got)
	}
	m.WriteRoot(t, root, materialtest.RootID, materialtest.Now+4*hour, m.PolicyKey)
	if got := m.Load(t).TimeLeft(materialtest.Now); got != 2*time.Hour {
		t.Errorf("with two keyrings holding the key, TimeLeft = %v, want 2h, the later", got)
	}
}

// TestReadyEndsWithTheOnlyKeyringThatHoldsTheKey is not ready once the one keyring holding the edge's
// key expires, though another keyring lasts longer.
func TestReadyEndsWithTheOnlyKeyringThatHoldsTheKey(t *testing.T) {
	const hour = materialtest.Lifetime
	m := materialtest.New(t)
	other := m.Services()
	other["edge"] = otherKey(t).Public().Text()
	m.AddKeyring(t, other, materialtest.Now+3*hour, m.PolicyKey)
	s := m.Load(t)
	if err := s.Ready(materialtest.Now + hour + 1); !errors.Is(err, material.ErrExpired) {
		t.Errorf("Ready past the keyring holding the key = %v, want ErrExpired", err)
	}
	if got := s.TimeLeft(materialtest.Now); got != time.Hour {
		t.Errorf("TimeLeft = %v, want 1h", got)
	}
}

// TestReadyFollowsTheBundlesRoot counts the latest root with the bundle's rootId, and no root of
// another tree.
func TestReadyFollowsTheBundlesRoot(t *testing.T) {
	const hour = materialtest.Lifetime
	m := materialtest.New(t)
	m.WriteKeyring(t, m.Services(), materialtest.Now+5*hour, m.PolicyKey)
	root, err := m.Root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	// The bundle's tree: a root ending in an hour and its renewal ending in three. Another tree's root
	// ends in half an hour.
	m.AddRoot(t, root, materialtest.RootID, materialtest.Now+3*hour, m.PolicyKey)
	m.AddRoot(t, root, "root-2", materialtest.Now+hour/2, m.PolicyKey)
	s := m.Load(t)
	if got := s.TimeLeft(materialtest.Now); got != 3*time.Hour {
		t.Errorf("TimeLeft = %v, want 3h, the bundle's latest root", got)
	}
	if err := s.Ready(materialtest.Now + hour + 1); err != nil {
		t.Errorf("Ready once the first root and the other tree's expired = %v", err)
	}
	if err := s.Ready(materialtest.Now + 3*hour + 1); !errors.Is(err, material.ErrExpired) {
		t.Errorf("Ready past the bundle's latest root = %v, want ErrExpired", err)
	}
}

// TestReadyFollowsEachMappedProofsRoot counts the root of a mapped receiver's proof where it is not the
// bundle's: the bundle names root-1, the proof of edge/orders names root-2, a root of the same tree, and
// root-2 expires first, so the material is ready only until then.
func TestReadyFollowsEachMappedProofsRoot(t *testing.T) {
	const hour = materialtest.Lifetime
	m := materialtest.New(t)
	m.WriteKeyring(t, m.Services(), materialtest.Now+5*hour, m.PolicyKey)
	root, err := m.Root.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	m.WriteRoot(t, root, materialtest.RootID, materialtest.Now+3*hour, m.PolicyKey)
	m.AddRoot(t, root, "root-2", materialtest.Now+hour/2, m.PolicyKey)
	p := m.Proofs["edge/orders"]
	p.RootID = "root-2"
	m.WriteBundle(t, "edge", materialtest.RootID, map[string]policy.Proof{"edge/orders": p})
	s := m.Load(t)
	if got := s.TimeLeft(materialtest.Now); got != 30*time.Minute {
		t.Errorf("TimeLeft = %v, want 30m, the proof's root", got)
	}
	if err := s.Ready(materialtest.Now + hour/2); err != nil {
		t.Errorf("Ready at the proof's root's notAfter = %v", err)
	}
	if err := s.Ready(materialtest.Now + hour/2 + 1); !errors.Is(err, material.ErrExpired) {
		t.Errorf("Ready past the proof's root = %v, want ErrExpired", err)
	}
}

// TestLoadRefusesABundleThatDoesNotLoad refuses a bundle file that is malformed or missing.
func TestLoadRefusesABundleThatDoesNotLoad(t *testing.T) {
	m := materialtest.New(t)
	m.WriteFile(t, m.Config.BundlePath, `{"proofs":{},"rootId":"root-1"}`+"\n")
	loadFails(t, m, material.ErrBundle)
	m.Config.BundlePath = filepath.Join(m.Dir, "absent.json")
	loadFails(t, m, material.ErrBundle)
}

// TestLoadRefusesABundleForAnotherService refuses the bundle of a service that is not edge.
func TestLoadRefusesABundleForAnotherService(t *testing.T) {
	m := materialtest.New(t)
	m.WriteBundle(t, "orders", materialtest.RootID, m.Proofs)
	loadFails(t, m, material.ErrBundleService)
}

// TestLoadRefusesABundleUnderAnUnloadedRoot refuses a bundle whose rootId no loaded root has.
func TestLoadRefusesABundleUnderAnUnloadedRoot(t *testing.T) {
	m := materialtest.New(t)
	m.WriteBundle(t, "edge", "root-2", m.Proofs)
	loadFails(t, m, material.ErrBundleRoot)
}

// TestLoadRefusesNoRoutes refuses a routes map that maps nothing.
func TestLoadRefusesNoRoutes(t *testing.T) {
	m := materialtest.New(t)
	m.Config.Routes = routes.Map{}
	loadFails(t, m, material.ErrRoutes)
}

// TestLoadRefusesAReceiverWithNoProof refuses a mapped receiver whose route from edge the bundle holds
// no proof for.
func TestLoadRefusesAReceiverWithNoProof(t *testing.T) {
	m := materialtest.New(t)
	m.Config.Routes = m.WriteRoutes(t, "shop/orders=orders\nshop/pay=payment\n")
	loadFails(t, m, material.ErrNoProof)
}

// TestLoadRefusesAProofThatDoesNotVerify refuses a mapped receiver's proof that does not prove its route
// against the root with the proof's rootId: another route's proof, or a proof naming a root not loaded.
func TestLoadRefusesAProofThatDoesNotVerify(t *testing.T) {
	m := materialtest.New(t)
	m.WriteBundle(t, "edge", materialtest.RootID,
		map[string]policy.Proof{"edge/orders": m.Proofs["edge/orders/payment"]})
	loadFails(t, m, material.ErrProof)
	p := m.Proofs["edge/orders"]
	p.RootID = "root-2"
	m.WriteBundle(t, "edge", materialtest.RootID, map[string]policy.Proof{"edge/orders": p})
	loadFails(t, m, material.ErrProof)
}

// TestNoPrintOfTheMaterialWritesTheEdgesKey prints the loaded material, which holds the edge's private key in an
// unexported field, by every verb and through both of log/slog's handlers: nothing written holds the key's text
// without its suite, or its seed's bytes in decimal, hex or base64.
func TestNoPrintOfTheMaterialWritesTheEdgesKey(t *testing.T) {
	m := materialtest.New(t)
	set := m.Load(t)
	text := bare(t, m.EdgeKey.Text())
	pkcs8, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil || len(pkcs8) != 48 {
		t.Fatalf("the edge's key text does not hold a 48-byte PKCS#8: %v", err)
	}
	seed := pkcs8[16:]
	leak := func(out string) string {
		if strings.Contains(out, text) {
			return "the key text"
		}
		for _, verb := range []string{"%v", "%d", "%x", "%X", "% x", "%b", "%o", "%q", "%s"} {
			if needle := strings.Trim(fmt.Sprintf(verb, seed[:8]), "[]"); len(needle) >= 8 && strings.Contains(out, needle) {
				return "the seed as " + verb + " writes bytes"
			}
		}
		for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding} {
			if strings.Contains(out, enc.EncodeToString(seed[:9])) {
				return "the seed in base64"
			}
		}
		return ""
	}
	if leak(fmt.Sprint(seed)) == "" || leak(m.EdgeKey.Text()) == "" {
		t.Fatal("the leak check does not find the seed printed as bytes, or the key text")
	}
	holders := map[string]any{"the set": set, "the set by value": *set, "a holder": struct{ s *material.Set }{set},
		"its key": set.Key()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%c", "%U", "%p"} {
		for name, v := range holders {
			if how := leak(fmt.Sprintf(verb, v)); how != "" {
				t.Errorf("%s of %s writes %s", verb, name, how)
			}
		}
	}
	for name, make := range map[string]func(*bytes.Buffer) slog.Handler{
		"slog's text handler": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		"slog's JSON handler": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var logged bytes.Buffer
		slog.New(make(&logged)).Info("material", "material", set, "value", *set)
		if how := leak(logged.String()); how != "" {
			t.Errorf("%s writes %s", name, how)
		}
	}
}
