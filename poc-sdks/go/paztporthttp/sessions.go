// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package paztporthttp

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sync"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/exact"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// SessionsConfig is a partner's configuration: its own policy material, which its handshake replies carry,
// the client policy keys it has pinned, and the limits and clock its sessions are kept by. Every member is
// required unless it says otherwise. [NewSessions] refuses a configuration that lacks one of the settings
// it names, or whose EntryKey, Keyring and ReplyCert do not name one key for Entry; whether Root and ReplyCert
// verify and are current is judged by each client instead: a root or certificate a client cannot check makes
// that client's handshakes fail or its sessions unsafe, which fails closed.
type SessionsConfig struct {
	// Root is the partner's own signed root, which every reply carries.
	Root policy.Root
	// Keyring is the partner's own signed keyring, which every reply carries. It must verify under
	// PolicyKey: a handshake judges it by its window alone.
	Keyring policy.KeyringFile
	// PolicyKey is the partner's own policy public key, as its key text: the key its clients pin.
	PolicyKey string
	// Entry is the partner's entry service, whose key signs the replies: the receiver every boundary stamp
	// must be addressed to.
	Entry string
	// EntryKey is the entry service's private key, which signs every reply in the entry-key form.
	EntryKey keys.Private
	// ReplyCert is the policy key's certificate for the entry service's key, which every reply carries.
	// A client accepts a reply only while it is current. Renewing it, or the partner's own root or
	// keyring, means a new Sessions, which forgets every session: each client's next call is refused
	// SESSION_UNKNOWN, and the call after opens a new session.
	ReplyCert policy.ReplyCert
	// Pinned are the client policy keys whose sessions may be attested, each as its key text. At least one is
	// required: with none, every session would be unsafe. [NewSessions] refuses one that is not a key text, and
	// one in a suite this SDK implements whose bytes are not a public key of it. It keeps one in a suite the SDK
	// does not implement, under which nothing verifies: see [Sessions.UnusablePinned].
	Pinned []string
	// ClientOrigins are the services allowed to start a chain in a client's attested session. At least one
	// is required: with none, no call could verify.
	ClientOrigins []string
	// UnsafeDisabled are the endpoints switched off in an unsafe session, each "<METHOD> <path pattern>",
	// as an unsafe session's reply lists them and [UnsafeEndpoints] refuses them. It may be empty.
	UnsafeDisabled []string
	// MaxPerPeer is how many sessions one peer may hold at once; a handshake that would give it more
	// evicts its least recently used. It must be positive. The spec leaves its value to the partner.
	MaxPerPeer int
	// IdleMs is how long, in milliseconds, a session no call has used is kept. It must be positive. The
	// spec leaves its value to the partner.
	IdleMs int64
	// CallMaxAgeMs and RunMaxAgeMs are each attested session's verifier's windows: see verify.Config.
	CallMaxAgeMs, RunMaxAgeMs int64
	// Extensions is the partner's extension settings: the extensions it acts on and the names it carries. A
	// partner has no verifier of its own, so each attested session's verifier is built with these, and every
	// reply lists the names it acts on, sorted (sessions.md, The reply). The zero value acts on none.
	Extensions verify.Extensions
	// Nonces is the replay cache every session's verifier shares. It must remember a key for at least
	// verify.NonceTTLFor(CallMaxAgeMs, RunMaxAgeMs), or NewSessions refuses the configuration.
	Nonces verify.NonceCache
	// Now is the partner's clock, in milliseconds since the Unix epoch: each handshake judges both sides'
	// material by it, the session verifiers check stamps against it, and it ages an idle session.
	Now func() int64
}

// Sessions is a partner's sessions: [Sessions.ServeHandshake] opens them and [Sessions.Accept] decides each
// call in the one it names. Each session is kept by its id and bound to the peer that opened it: the client
// certificate's issuer and the service it names, both of which the transport authenticated. A call is in a
// session only when that same issuer and service name it; the service alone is not enough, since another CA
// the transport trusts could issue a certificate with the same name.
//
// A handshake adds a session and replaces none, so replicas that share a certificate each keep their own,
// and a client that opens a new session does not cut off calls still in flight in its earlier one. A
// peer holds at most MaxPerPeer sessions: one more evicts its least recently used, and only its own. A
// session no call has used for IdleMs expires. An evicted or expired id is simply unknown, as one from
// before a restart is.
//
// An attested session has a verifier of its own, pinned to the keyring and root the client presented in
// the handshake, with the session id as its sess, so a stamp made in one session never verifies in
// another; all of them share the one nonce cache. An unsafe session has none.
//
// Sessions is safe for concurrent use when its nonce cache and clock are: one mutex guards the sessions,
// so concurrent handshakes from one peer never leave it over its cap, and no request is verified while it
// is held.
type Sessions struct {
	cfg SessionsConfig
	// unusable holds the places in cfg.Pinned of the keys kept though the SDK cannot use them.
	unusable []int

	mu     sync.Mutex
	byID   map[string]*sessionEntry
	byPeer map[peerKey][]*sessionEntry // each peer's sessions, least recently used first
}

// peerKey is the authenticated peer a session is bound to: the certificate's issuer, as RFC 2253 text,
// and the service its subject names.
type peerKey struct{ issuer, svc string }

// sessionEntry is one session kept. Only lastUsed changes, under the lock.
type sessionEntry struct {
	id       string
	peer     peerKey
	verifier *verify.Verifier // nil for an unsafe session
	lastUsed int64
}

// NewSessions returns a partner's sessions, none open yet, configured by its own copy of cfg. It refuses
// a configuration with no pinned client policy key, a pinned key it must not keep (below), no client origin, no
// entry service, no EntryKey, a MaxPerPeer, IdleMs, CallMaxAgeMs or RunMaxAgeMs that is not positive, no nonce
// cache, one that forgets a key sooner than RunMaxAgeMs and CallMaxAgeMs together, no clock, or a Keyring that
// does not verify under PolicyKey, which a PolicyKey this SDK cannot use never lets it do. It refuses, too, an
// EntryKey that is not the key the Keyring holds for Entry, compared as key text, and a ReplyCert that is for
// another service or another key: such a partner would sign replies no client accepts. Whether the Root and the
// ReplyCert verify and are current is each client's to judge, at each handshake.
//
// Each pinned client policy key is judged by what it holds, in the order given, and a refusal names its place
// in Pinned and never quotes it:
//
//   - text that is not a key text is refused: a key with no suite, as an earlier wire version wrote it, is such
//     text;
//   - a key text in a suite this SDK implements whose bytes are not a public key of it is refused: a private
//     key's text, put where the pin belongs, is one, and is a secret no message may hold;
//   - a key text in a suite this SDK does not implement is kept. Nothing verifies under it, so that client's
//     sessions open unsafe (sessions.md, Status), which fails closed.
//
// This package logs nothing, so a pin kept in the third way is silent here: every handshake of that client
// opens unsafe with no cause given. An embedder should ask [Sessions.UnusablePinned] once after NewSessions and
// log a warning for each place it returns, naming the place, or the file the pin came from, and never the text.
func NewSessions(cfg SessionsConfig) (*Sessions, error) {
	switch {
	case len(cfg.Pinned) == 0:
		return nil, errors.New("paztport http: SessionsConfig.Pinned holds no client policy key")
	case len(cfg.ClientOrigins) == 0:
		return nil, errors.New("paztport http: SessionsConfig.ClientOrigins holds no client origin")
	case cfg.Entry == "":
		return nil, errors.New("paztport http: SessionsConfig.Entry must name the partner's entry service")
	case cfg.EntryKey.IsZero():
		return nil, errors.New("paztport http: SessionsConfig.EntryKey must be the entry service's private key")
	case cfg.MaxPerPeer < 1:
		return nil, errors.New("paztport http: SessionsConfig.MaxPerPeer must be positive")
	case cfg.IdleMs < 1:
		return nil, errors.New("paztport http: SessionsConfig.IdleMs must be positive")
	case cfg.CallMaxAgeMs < 1:
		return nil, errors.New("paztport http: SessionsConfig.CallMaxAgeMs must be positive")
	case cfg.RunMaxAgeMs < 1:
		return nil, errors.New("paztport http: SessionsConfig.RunMaxAgeMs must be positive")
	case cfg.Nonces == nil:
		return nil, errors.New("paztport http: SessionsConfig.Nonces must be a nonce cache")
	case cfg.RunMaxAgeMs > math.MaxInt64-cfg.CallMaxAgeMs || cfg.Nonces.TTL() < cfg.RunMaxAgeMs+cfg.CallMaxAgeMs:
		// Both windows are positive here. Check 11 would refuse every call under such a cache.
		return nil, errors.New("paztport http: SessionsConfig.Nonces must remember a key for at least " +
			"RunMaxAgeMs and CallMaxAgeMs together")
	case cfg.Now == nil:
		return nil, errors.New("paztport http: SessionsConfig.Now must be a clock")
	case !cfg.Keyring.Verifies(cfg.PolicyKey):
		return nil, errors.New("paztport http: SessionsConfig.Keyring does not verify under SessionsConfig.PolicyKey")
	}
	// The entry key signs every reply, and a client takes a reply only when its signer is the key the keyring
	// holds for the entry service and the certificate names: any other key would sign replies no client accepts.
	entryKey, listed := cfg.Keyring.Services[cfg.Entry]
	switch {
	case !listed:
		return nil, errors.New("paztport http: SessionsConfig.Keyring holds no key for SessionsConfig.Entry")
	case cfg.EntryKey.Public().Text() != entryKey:
		return nil, errors.New("paztport http: SessionsConfig.EntryKey is not the key SessionsConfig.Keyring holds " +
			"for SessionsConfig.Entry")
	case cfg.ReplyCert.Svc != cfg.Entry:
		return nil, errors.New("paztport http: SessionsConfig.ReplyCert is not for SessionsConfig.Entry")
	case cfg.ReplyCert.Key != entryKey:
		return nil, errors.New("paztport http: SessionsConfig.ReplyCert is for another key than " +
			"SessionsConfig.EntryKey")
	}
	unusable, err := pinnedClientKeys(cfg.Pinned)
	if err != nil {
		return nil, err
	}
	cfg.Keyring.Services = maps.Clone(cfg.Keyring.Services)
	cfg.Pinned = slices.Clone(cfg.Pinned)
	cfg.ClientOrigins = slices.Clone(cfg.ClientOrigins)
	cfg.UnsafeDisabled = slices.Clone(cfg.UnsafeDisabled)
	return &Sessions{
		cfg:      cfg,
		unusable: unusable,
		byID:     map[string]*sessionEntry{},
		byPeer:   map[peerKey][]*sessionEntry{},
	}, nil
}

// pinnedClientKeys judges each pinned client policy key as NewSessions says, and returns the places of those
// kept though the SDK cannot use them, or the refusal of the first it must not keep. A refusal names the place,
// counted from 0 as an index of SessionsConfig.Pinned, and never the text.
func pinnedClientKeys(pinned []string) (unusable []int, err error) {
	for i, text := range pinned {
		pub, err := keys.ParsePublic(text)
		switch {
		case err != nil:
			return nil, fmt.Errorf("paztport http: SessionsConfig.Pinned[%d] is not a key text (<suite>.<base64url>): "+
				"a key that names no signature suite was written for an earlier wire version", i)
		case keys.Implements(pub.Suite()) && !pub.Usable():
			return nil, fmt.Errorf("paztport http: SessionsConfig.Pinned[%d] is in the suite %s and its bytes are not "+
				"a public key of it", i, pub.Suite())
		case !pub.Usable():
			unusable = append(unusable, i)
		}
	}
	return unusable, nil
}

// UnusablePinned returns the places, as indexes of the SessionsConfig.Pinned the sessions were built with, of
// the pinned client policy keys this SDK cannot use: each is a key text in a signature suite the SDK does not
// implement. It is empty when every pinned key can be used. Nothing verifies under such a key, so every session
// of the client it belongs to opens unsafe, and nothing else says why. The embedder logs a warning for each
// place once, at start-up, naming the place or the file the pin was read from and never the key text.
//
// One pin that verifies nothing is not reported: an ed25519 key whose bytes read as a key and hold a point of
// small order, or one that is not canonical. The suite's rules refuse every signature under it, so its client's
// sessions open unsafe too. No keygen makes such a key.
func (s *Sessions) UnusablePinned() []int {
	return slices.Clone(s.unusable)
}

// add keeps e, a session just opened: it refuses an id already in use, which would take a repeated server
// nonce, leaving every session as it was; otherwise it drops every expired session, adds e as its peer's
// most recently used, and evicts that peer's least recently used down to the cap.
func (s *Sessions) add(e *sessionEntry) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.byID[e.id]; ok {
		return false
	}
	now := s.cfg.Now()
	for _, old := range s.byID {
		if idleExpired(now, old.lastUsed, s.cfg.IdleMs) {
			s.remove(old)
		}
	}
	e.lastUsed = now
	s.byID[e.id] = e
	own := append(s.byPeer[e.peer], e)
	if over := len(own) - s.cfg.MaxPerPeer; over > 0 {
		for _, old := range own[:over] {
			delete(s.byID, old.id)
		}
		own = slices.Delete(own, 0, over)
	}
	s.byPeer[e.peer] = own
	return true
}

// find returns the live session id that the peer issuer, svc opened, and true, marking it used now. It
// returns false for a peer with no issuer or no service, an unknown id, another peer's, and an expired
// one, which it drops.
func (s *Sessions) find(issuer, svc, id string) (*sessionEntry, bool) {
	if issuer == "" || svc == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.byID[id]
	if !ok || e.peer != (peerKey{issuer: issuer, svc: svc}) {
		return nil, false
	}
	now := s.cfg.Now()
	if idleExpired(now, e.lastUsed, s.cfg.IdleMs) {
		s.remove(e)
		return nil, false
	}
	e.lastUsed = now
	own := s.byPeer[e.peer]
	i := slices.Index(own, e)
	s.byPeer[e.peer] = append(slices.Delete(own, i, i+1), e)
	return e, true
}

// remove forgets e, and its peer when it was the peer's last; under the lock.
func (s *Sessions) remove(e *sessionEntry) {
	delete(s.byID, e.id)
	own := slices.DeleteFunc(s.byPeer[e.peer], func(o *sessionEntry) bool { return o == e })
	if len(own) == 0 {
		delete(s.byPeer, e.peer)
		return
	}
	s.byPeer[e.peer] = own
}

// idleExpired reports whether a session last used at lastUsed has expired at now: now - lastUsed >= idle,
// computed exactly, for a positive idle.
func idleExpired(now, lastUsed, idle int64) bool {
	return !exact.AtMost(now, lastUsed, idle-1)
}
