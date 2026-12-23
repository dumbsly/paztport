// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package offline_test

import (
	"bytes"
	"math"
	"slices"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/json"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors/vectorkey"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
	"github.com/dumbsly/paztport/poc-sdks/go/offline"
	"github.com/dumbsly/paztport/poc-sdks/go/policy"
	"github.com/dumbsly/paztport/poc-sdks/go/reason"
	"github.com/dumbsly/paztport/poc-sdks/go/stamp"
	"github.com/dumbsly/paztport/poc-sdks/go/verify"
)

// The fixture's times: the origin's ts, and the last stamp's.
const (
	start int64 = 1767225598500
	end   int64 = 1767225599500
)

const prompt = "refund order 7"

func ptr[T any](v T) *T { return &v }

// setup is one recorded chain, the offline verifier's Config for it and the record set it is verified in.
// The fixture is the mesh policy of v5.json: gateway, then orders, calling payment, in a run started with
// prompt, each attaching the empty block and recorded with no blocks token, in a record set that has spent nothing.
type setup struct {
	t      testing.TB
	stamps []stamp.Stamp                 // nil for no chain
	pre    []func(i int, s *stamp.Stamp) // before signing, once prev links to the stamp before
	post   []func(i int, s *stamp.Stamp) // after signing
	wire   func([]byte) []byte           // on the chain's wire bytes, if set
	// committed is the token of the proof the signer of the stamp whose rcv ends the route sent, and so commits
	// to: the last stamp of a call, the one before it of a response; nil is a signer that sent none. It starts as
	// the proof recorded with the chain; a test that changes in.Proof alone changes the record, not what was
	// signed for.
	committed *string
	cfg       offline.Config
	in        offline.Input
	records   *offline.RecordSet
}

// mesh returns the fixture's setup, which verifies OK.
func mesh(t testing.TB) *setup {
	t.Helper()
	p := vectors.Load(t, "v5.json").Get("policies").Get("mesh")
	root, err := b64.Decode(p.Get("root").Str())
	if err != nil {
		t.Fatal(err)
	}
	bind, err := stamp.PromptBinding(prompt)
	if err != nil {
		t.Fatal(err)
	}
	return &setup{
		t:         t,
		committed: ptr(p.Get("proofTokens").Get("gateway/orders/payment").Str()),
		stamps: []stamp.Stamp{
			{Svc: "gateway", Inst: "gw-1", RID: "rid-1", TS: start, Rcv: "orders", Bind: bind},
			{Svc: "orders", Inst: "ord-1", RID: "rid-1", TS: end, Rcv: "payment", Bind: "bind-1"},
		},
		cfg: offline.Config{
			Keyrings: []verify.PinnedKeyring{{
				Keys:     policy.Keyring{"gateway": pub(t, "gateway"), "orders": pub(t, "orders")},
				NotAfter: math.MaxInt64,
			}},
			Roots:          []verify.PinnedRoot{{Root: root, RootID: p.Get("rootId").Str(), NotAfter: math.MaxInt64}},
			AllowedOrigins: []string{"gateway"},
			RunMaxAgeMs:    ptr[int64](verify.RunMaxAgeMs),
			CallMaxAgeMs:   ptr[int64](verify.CallMaxAgeMs),
		},
		in: offline.Input{
			ExpectedBind:    ptr("bind-1"),
			Proof:           ptr(p.Get("proofTokens").Get("gateway/orders/payment").Str()),
			Receiver:        "payment",
			ReceiverInRoute: true,
			NonceKey:        ptr("rid-1|orders|req"),
			Recorded:        &offline.RecordedTimes{Last: end, RunGiven: true, Run: []int64{start - 7, start}},
			Prompt:          ptr(prompt),
		},
		records: new(offline.RecordSet), // the zero RecordSet is an empty one
	}
}

func pub(t testing.TB, name string) keys.Public {
	t.Helper()
	_, pub := vectorkey.Vector(t, name)
	return pub
}

// send makes tok the proof the chain's signer sent and the record holds: nil is a signer that sent none.
func (s *setup) send(tok *string) {
	s.in.Proof, s.committed = tok, tok
}

// commitment returns the commitment a stamp holds to the proof whose token is tok: "" for nil.
func commitment(t testing.TB, tok *string) string {
	t.Helper()
	if tok == nil {
		return ""
	}
	p, err := policy.ReadProof(*tok)
	if err != nil {
		t.Fatalf("the proof to commit to does not read: %v", err)
	}
	c, err := policy.CommitProof(&p)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// otherProof returns the token of a valid proof for another route than the fixture's, under another policy.
func otherProof(t testing.TB) string {
	t.Helper()
	return vectors.Load(t, "v5.json").Get("policies").Get("ops").Get("proofTokens").Get("gateway/orders#createOrder").Str()
}

// edit changes stamp i before it is signed.
func (s *setup) edit(i int, f func(*stamp.Stamp)) {
	s.pre = append(s.pre, func(j int, st *stamp.Stamp) {
		if j == i {
			f(st)
		}
	})
}

// tamper changes stamp i after it is signed.
func (s *setup) tamper(i int, f func(*stamp.Stamp)) {
	s.post = append(s.post, func(j int, st *stamp.Stamp) {
		if j == i {
			f(st)
		}
	})
}

// times signs the origin at origin and the last stamp at last, and records them so.
func (s *setup) times(origin, last int64) {
	s.edit(0, func(st *stamp.Stamp) { st.TS = origin })
	s.edit(1, func(st *stamp.Stamp) { st.TS = last })
	s.in.Recorded = &offline.RecordedTimes{Last: last, RunGiven: true, Run: []int64{origin}}
}

// token signs the setup's stamps, each with its own service's key, and returns the chain's token.
func (s *setup) token(t testing.TB) string {
	t.Helper()
	c := make(stamp.Chain, len(s.stamps))
	committing := len(s.stamps) - 1
	if !s.in.ReceiverInRoute {
		committing--
	}
	for i, st := range s.stamps {
		if i > 0 {
			prev, err := stamp.PrevOf(c[i-1].Sig)
			if err != nil {
				t.Fatalf("PrevOf: %v", err)
			}
			st.Prev = prev
		}
		if i == committing {
			st.Proof = commitment(t, s.committed)
		}
		for _, f := range s.pre {
			f(i, &st)
		}
		priv, _ := vectorkey.Vector(t, s.stamps[i].Svc)
		signed, err := stamp.Sign(st, priv)
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		for _, f := range s.post {
			f(i, &signed)
		}
		c[i] = signed
	}
	b, err := c.Wire()
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	if s.wire != nil {
		b = s.wire(b)
	}
	return b64.Encode(b)
}

// attach makes each stamp i commit to bs[i] and records bs as the blocks token.
func (s *setup) attach(t testing.TB, bs ...stamp.Block) {
	t.Helper()
	for i, b := range bs {
		s.edit(i, func(st *stamp.Stamp) { st.Ext = b.Commit() })
	}
	tok, err := stamp.Blocks(bs).Token()
	if err != nil {
		t.Fatal(err)
	}
	s.in.Blocks = &tok
}

// block returns the block naming each extension in items with its items, requiring requires.
func block(t testing.TB, items map[string][]string, requires ...string) stamp.Block {
	t.Helper()
	b, err := stamp.NewBlock(items, requires)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// full verifies the setup's recorded chain once and returns the result, its hand-over included.
func (s *setup) full(t *testing.T) verify.Result {
	t.Helper()
	in := s.in
	if s.stamps != nil {
		in.Chain = ptr(s.token(t))
	}
	return s.records.Verify(in, s.cfg)
}

// run verifies the setup's recorded chain once, and returns the result less its hand-over, once bare has checked
// it.
func (s *setup) run(t *testing.T) verify.Result {
	t.Helper()
	return bare(t, s.full(t))
}

// bare checks that r carries a hand-over exactly when it is OK, a verified one, and returns r without it, so that
// a test compares the rest with ==.
func bare(t *testing.T, r verify.Result) verify.Result {
	t.Helper()
	if (r.HandOver != nil) != r.OK() {
		t.Fatalf("a %s result has the hand-over %v", r.Reason, r.HandOver)
	}
	if r.HandOver != nil && !r.HandOver.Verified() {
		t.Fatal("an OK result hands over items as not verified")
	}
	r.HandOver = nil
	return r
}

// named returns the result the spec names for code on a recorded call: the last stamp for OK and for an
// unproven route, and no one otherwise, PROOF_MISMATCH included.
func named(code reason.Code) verify.Result {
	r := verify.Result{Reason: code}
	if code == reason.OK || code == reason.PathNotAllowed {
		r.SuspectSvc, r.SuspectInst = "orders", "ord-1"
	}
	return r
}

// namedIn returns the result the spec names for code on the chain of s, a call or a response: as named, but
// that a response's unproven route names no one, its last signer having signed for no proof.
func namedIn(s *setup, code reason.Code) verify.Result {
	if code == reason.PathNotAllowed && !s.in.ReceiverInRoute {
		return verify.Result{Reason: code}
	}
	return named(code)
}

// A fault breaks one check of the offline order.
type fault struct {
	name string
	code reason.Code
	make func(*setup)
}

// faults are one or more for each check of the offline order, in its order.
var faults = []fault{
	{"no keyring counting for the record", reason.PolicyExpired, func(s *setup) {
		s.cfg.Keyrings[0].NotAfter = end - 1
	}},
	{"no root counting for the record", reason.PolicyExpired, func(s *setup) { s.cfg.Roots[0].NotAfter = end - 1 }},
	{"no chain", reason.ChainMissing, func(s *setup) { s.stamps = nil }},
	{"an empty chain token", reason.ChainMissing, func(s *setup) {
		s.stamps = nil
		s.in.Chain = ptr("")
	}},
	{"a stamp of version 3", reason.ChainMissing, func(s *setup) {
		s.wire = func(b []byte) []byte { return bytes.Replace(b, []byte(`"v":5`), []byte(`"v":3`), 1) }
	}},
	{"a stamp of version 4", reason.ChainMissing, func(s *setup) {
		s.wire = func(b []byte) []byte { return bytes.Replace(b, []byte(`"v":5`), []byte(`"v":4`), 1) }
	}},
	{"an origin not allowed", reason.BadOrigin, func(s *setup) { s.cfg.AllowedOrigins = []string{"orders"} }},
	{"a bad signature", reason.BadSignature, func(s *setup) { s.tamper(1, func(st *stamp.Stamp) { st.Inst = "ord-2" }) }},
	{"no key for a signer", reason.BadSignature, func(s *setup) { delete(s.cfg.Keyrings[0].Keys, "orders") }},
	{"a broken link", reason.BrokenLink, func(s *setup) { s.edit(1, func(st *stamp.Stamp) { st.Prev = "AAAA" }) }},
	{"an inner rcv for another hop", reason.BindingMismatch, func(s *setup) {
		s.edit(0, func(st *stamp.Stamp) { st.Rcv = "payment" })
	}},
	{"a chain for another receiver", reason.BindingMismatch, func(s *setup) { s.in.Receiver = "billing" }},
	{"another rid", reason.RIDMismatch, func(s *setup) { s.edit(1, func(st *stamp.Stamp) { st.RID = "rid-2" }) }},
	{"filed under another rid", reason.RIDMismatch, func(s *setup) { s.in.RID = ptr("rid-2") }},
	{"another session", reason.SessionUnknown, func(s *setup) { s.cfg.Sess = "sess-1" }},
	{"another recorded time", reason.TimeMismatch, func(s *setup) { s.in.Recorded.Last = end + 1 }},
	{"an origin not among the run's start times", reason.TimeMismatch, func(s *setup) {
		s.in.Recorded.Run = []int64{start - 1, start + 1}
	}},
	{"a run that gives no start times", reason.TimeMismatch, func(s *setup) { s.in.Recorded.Run = nil }},
	{"a last stamp past the run's age", reason.Expired, func(s *setup) { s.cfg.RunMaxAgeMs = ptr(end - start - 1) }},
	{"an origin past the call window after the last stamp", reason.Expired, func(s *setup) {
		s.times(end, start)
		s.cfg.CallMaxAgeMs = ptr(end - start - 1)
	}},
	{"no recorded time", reason.TimeMismatch, func(s *setup) { s.in.Recorded = nil }},
	{"no limits, a run past the default run age", reason.Expired, func(s *setup) {
		s.times(start, start+verify.RunMaxAgeMs+1)
		s.cfg.RunMaxAgeMs, s.cfg.CallMaxAgeMs = nil, nil
	}},
	{"another prompt", reason.PromptMismatch, func(s *setup) { s.in.Prompt = ptr("refund order 8") }},
	{"no prompt", reason.PromptMismatch, func(s *setup) { s.in.Prompt = nil }},
	{"a prompt that is not UTF-8", reason.PromptMismatch, func(s *setup) { s.in.Prompt = ptr(prompt + "\xff") }},
	{"a prompt that is not UTF-8, and an origin binding nothing", reason.PromptMismatch, func(s *setup) {
		s.edit(0, func(st *stamp.Stamp) { st.Bind = "" })
		s.in.Prompt = ptr("\xff")
	}},
	{"another binding", reason.BindingMismatch, func(s *setup) { s.in.ExpectedBind = ptr("bind-0") }},
	{"no expected binding", reason.BindingMismatch, func(s *setup) { s.in.ExpectedBind = nil }},
	{"recorded with no proof, its stamp committing to one", reason.ProofMismatch, func(s *setup) { s.in.Proof = nil }},
	{"recorded with another route's proof", reason.ProofMismatch, func(s *setup) { s.in.Proof = ptr(otherProof(s.t)) }},
	{"recorded with a proof, its stamp committing to none", reason.ProofMismatch, func(s *setup) { s.committed = nil }},
	{"recorded with a proof that does not read", reason.ProofMismatch, func(s *setup) { s.in.Proof = ptr("e30") }},
	{"an empty blocks token", reason.ExtensionMismatch, func(s *setup) { s.in.Blocks = ptr("") }},
	{"a name not allowed", reason.ExtensionNotAllowed, func(s *setup) {
		s.attach(s.t, stamp.EmptyBlock, block(s.t, map[string][]string{"other": {}}))
		s.cfg.Extensions = allowing(s.t, nil, []string{"example"})
	}},
	{"no nonce key", reason.Replay, func(s *setup) { s.in.NonceKey = nil }},
	{"a key spent in the record set", reason.Replay, func(s *setup) {
		s.records = offline.NewRecordSet("rid-1|orders|req")
	}},
	{"no proof, and none committed to", reason.PathNotAllowed, func(s *setup) { s.send(nil) }},
	{"another route's proof, as its signer committed to it", reason.PathNotAllowed, func(s *setup) {
		s.send(ptr(otherProof(s.t)))
	}},
	{"a proof that does not read, beside a stamp that commits to none", reason.PathNotAllowed, func(s *setup) {
		s.in.Proof, s.committed = ptr("e30"), nil
	}},
	{"a route the proof does not prove", reason.PathNotAllowed, func(s *setup) { s.in.ReceiverInRoute = false }},
	{"a proof for another tree", reason.PathNotAllowed, func(s *setup) { s.cfg.Roots[0].RootID = "v0" }},
}

// TestOK pins the fixture: it verifies, and names its last signer.
func TestOK(t *testing.T) {
	if got, want := mesh(t).run(t), named(reason.OK); got != want {
		t.Fatalf("Verify = %+v, want %+v", got, want)
	}
}

// TestEachCheck breaks each check alone, and expects its code and the spec's naming: only OK and a call's
// PATH_NOT_ALLOWED name the last stamp.
func TestEachCheck(t *testing.T) {
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			s := mesh(t)
			f.make(s)
			if got, want := s.run(t), namedIn(s, f.code); got != want {
				t.Fatalf("Verify = %+v, want %+v", got, want)
			}
		})
	}
}

// TestOrder breaks two adjacent checks of the offline order at once, for each pair, and expects the first.
// Check 7's three parts are pinned in their own order: the recorded times, the age limits, the prompt.
func TestOrder(t *testing.T) {
	byName := map[string]fault{}
	for _, f := range faults {
		byName[f.name] = f
	}
	pairs := [][2]string{
		{"no keyring counting for the record", "no chain"},
		{"no root counting for the record", "an empty chain token"},
		{"a stamp of version 3", "an origin not allowed"},
		{"an origin not allowed", "a bad signature"},
		{"a bad signature", "an inner rcv for another hop"},
		{"a broken link", "a chain for another receiver"},
		{"an inner rcv for another hop", "another rid"},
		{"a chain for another receiver", "filed under another rid"},
		{"filed under another rid", "another session"},
		{"another session", "another recorded time"},
		{"another session", "no recorded time"},
		{"no recorded time", "no limits, a run past the default run age"},
		{"another recorded time", "a last stamp past the run's age"},
		{"an origin not among the run's start times", "no limits, a run past the default run age"},
		{"a last stamp past the run's age", "another prompt"},
		{"no limits, a run past the default run age", "no prompt"},
		{"another recorded time", "another prompt"},
		{"another prompt", "another binding"},
		{"no prompt", "an empty blocks token"},
		{"another prompt", "recorded with no proof, its stamp committing to one"},
		{"another binding", "recorded with no proof, its stamp committing to one"},
		{"another binding", "an empty blocks token"},
		{"another binding", "a name not allowed"},
		{"recorded with no proof, its stamp committing to one", "an empty blocks token"},
		{"recorded with another route's proof", "a name not allowed"},
		{"recorded with no proof, its stamp committing to one", "no nonce key"},
		{"recorded with a proof, its stamp committing to none", "a key spent in the record set"},
		{"an empty blocks token", "no nonce key"},
		{"an empty blocks token", "a key spent in the record set"},
		{"a name not allowed", "no nonce key"},
		{"a name not allowed", "a key spent in the record set"},
		{"no nonce key", "no proof, and none committed to"},
		{"a key spent in the record set", "a proof for another tree"},
	}
	for _, p := range pairs {
		first, second := byName[p[0]], byName[p[1]]
		if first.make == nil || second.make == nil {
			t.Fatalf("no fault named %q or %q", p[0], p[1])
		}
		t.Run(p[0]+", then "+p[1], func(t *testing.T) {
			s := mesh(t)
			second.make(s)
			first.make(s)
			if got, want := s.run(t), namedIn(s, first.code); got != want {
				t.Fatalf("Verify = %+v, want %+v", got, want)
			}
		})
	}
}

// TestRecordedTimes pins what check 7 compares: with no recorded times, no time; with no start times, only
// the last stamp's. Start times are given when RunGiven says so or Run holds any, so that neither a run
// whose records give none nor a flag left unset compares nothing.
func TestRecordedTimes(t *testing.T) {
	type times = offline.RecordedTimes
	tests := []struct {
		name     string
		recorded *offline.RecordedTimes
		code     reason.Code
	}{
		{"none", nil, reason.TimeMismatch},
		{"the last stamp's, and no start times", &times{Last: end}, reason.OK},
		{"another last, and no start times", &times{Last: start}, reason.TimeMismatch},
		{"the origin's as the last", &times{Last: start, RunGiven: true, Run: []int64{start}}, reason.TimeMismatch},
		{"the origin's, one of several", &times{Last: end, RunGiven: true, Run: []int64{1, start, 2}}, reason.OK},
		{"start times given, none of them", &times{Last: end, RunGiven: true}, reason.TimeMismatch},
		{"start times given, an empty list", &times{Last: end, RunGiven: true, Run: []int64{}}, reason.TimeMismatch},
		{"no start times, an empty list", &times{Last: end, Run: []int64{}}, reason.OK},
		{"start times not flagged, the origin's among them", &times{Last: end, Run: []int64{start}}, reason.OK},
		{"start times not flagged, the origin's not among them", &times{Last: end, Run: []int64{start + 1}},
			reason.TimeMismatch},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.in.Recorded = tt.recorded
			if got := s.run(t); got != named(tt.code) {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestAgeLimits pins check 7's age limits at their bounds. A limit not configured is its live default,
// each on its own, so no configuration leaves the age unlimited.
func TestAgeLimits(t *testing.T) {
	tests := []struct {
		name         string
		origin, last int64
		run, call    *int64
		code         reason.Code
	}{
		{"the last stamp at the run's age", start, end, ptr(end - start), ptr[int64](0), reason.OK},
		{"the last stamp past the run's age", start, end, ptr(end - start - 1), ptr[int64](0), reason.Expired},
		{"the origin at the call window after the last", end, start, ptr[int64](0), ptr(end - start), reason.OK},
		{"the origin past the call window", end, start, ptr[int64](0), ptr(end - start - 1), reason.Expired},
		{"the origin and the last stamp at once", start, start, ptr[int64](0), ptr[int64](0), reason.OK},
		{"no limits, a run at the default run age", 0, verify.RunMaxAgeMs, nil, nil, reason.OK},
		{"no limits, a run past the default run age", 0, verify.RunMaxAgeMs + 1, nil, nil, reason.Expired},
		{"no limits, an origin at the default call window", verify.CallMaxAgeMs, 0, nil, nil, reason.OK},
		{"no limits, an origin past the default call window", verify.CallMaxAgeMs + 1, 0, nil, nil, reason.Expired},
		{"no limits, a run of years", 0, json.MaxSafe, nil, nil, reason.Expired},
		{"no limits, an origin years after", json.MaxSafe, 0, nil, nil, reason.Expired},
		{"no run limit, the default run age", 0, verify.RunMaxAgeMs, nil, ptr[int64](0), reason.OK},
		{"no run limit, past the default run age", 0, verify.RunMaxAgeMs + 1, nil, ptr[int64](0), reason.Expired},
		{"no run limit, the call limit still applies", verify.CallMaxAgeMs, 0, nil, ptr[int64](0), reason.Expired},
		{"no call limit, the default call window", verify.CallMaxAgeMs, 0, ptr[int64](0), nil, reason.OK},
		{"no call limit, past the default call window", verify.CallMaxAgeMs + 1, 0, ptr[int64](0), nil, reason.Expired},
		{"no call limit, the run limit still applies", 0, 1, ptr[int64](0), nil, reason.Expired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.times(tt.origin, tt.last)
			s.cfg.RunMaxAgeMs, s.cfg.CallMaxAgeMs = tt.run, tt.call
			if got := s.run(t); got != named(tt.code) {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestExtremeTimes holds check 7 to times and limits at the ends of int64: no difference wraps, so none
// passes a check it fails exactly. A recorded time no stamp can carry is TIME_MISMATCH, which comes before
// the age limits; limits below every difference are EXPIRED; limits above every difference hold.
func TestExtremeTimes(t *testing.T) {
	tests := []struct {
		name         string
		origin, last int64
		recorded     *offline.RecordedTimes
		run, call    int64
		code         reason.Code
	}{
		{"a recorded time of 2^63 - 1", 0, 1, &offline.RecordedTimes{Last: math.MaxInt64}, 1, 1, reason.TimeMismatch},
		{"a recorded time of -2^63", 0, 1, &offline.RecordedTimes{Last: math.MinInt64}, 1, 1, reason.TimeMismatch},
		{"a start time of -2^63", 0, 1, &offline.RecordedTimes{Last: 1, Run: []int64{math.MinInt64}}, 1, 1,
			reason.TimeMismatch},
		{"a run limit of -2^63", 0, json.MaxSafe, nil, math.MinInt64, math.MaxInt64, reason.Expired},
		{"a call limit of -2^63", 0, json.MaxSafe, nil, math.MaxInt64, math.MinInt64, reason.Expired},
		{"a call limit of -2^63, the origin last", json.MaxSafe, 0, nil, math.MaxInt64, math.MinInt64, reason.Expired},
		{"a run limit of -2^63, the origin last", json.MaxSafe, 0, nil, math.MinInt64, math.MaxInt64, reason.Expired},
		{"limits of 2^63 - 1", 0, json.MaxSafe, nil, math.MaxInt64, math.MaxInt64, reason.OK},
		{"limits of 2^63 - 1, the origin last", json.MaxSafe, 0, nil, math.MaxInt64, math.MaxInt64, reason.OK},
		{"the widest run, one short", 0, json.MaxSafe, nil, json.MaxSafe - 1, 0, reason.Expired},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mesh(t)
			s.times(tt.origin, tt.last)
			if tt.recorded != nil {
				s.in.Recorded = tt.recorded
			}
			s.cfg.RunMaxAgeMs, s.cfg.CallMaxAgeMs = ptr(tt.run), ptr(tt.call)
			if got := s.run(t); got != named(tt.code) {
				t.Fatalf("Verify = %+v, want %s", got, tt.code)
			}
		})
	}
}

// TestRID pins check 5's rid: the one the record files the chain under, or the origin's when it gives none.
func TestRID(t *testing.T) {
	for _, rid := range []*string{nil, ptr("rid-1")} {
		s := mesh(t)
		s.in.RID = rid
		if got := s.run(t); got != named(reason.OK) {
			t.Fatalf("RID %v: Verify = %+v, want OK", rid, got)
		}
	}
	s := mesh(t)
	s.edit(0, func(st *stamp.Stamp) { st.RID = "rid-2" })
	s.edit(1, func(st *stamp.Stamp) { st.RID = "rid-2" })
	s.in.RID = ptr("rid-1")
	if got := s.run(t); got != named(reason.RIDMismatch) {
		t.Fatalf("a chain of another rid filed under rid-1: Verify = %+v, want RID_MISMATCH", got)
	}
}

// TestSpending pins check 11: a chain spends its key only once checks 1 to 9b hold, and spends it whatever
// check 12 then says; a spent key is a replay however much later its copy was recorded. Whether a fault
// spent the key shows in the record set: the fixture's own chain, verified in it next, is a replay or not.
func TestSpending(t *testing.T) {
	for _, f := range faults {
		t.Run(f.name, func(t *testing.T) {
			s := mesh(t)
			f.make(s)
			got := s.run(t).Reason
			spent := got == reason.OK || got == reason.PathNotAllowed || f.name == "a key spent in the record set"
			next := mesh(t)
			next.records = s.records
			want := named(reason.OK)
			if spent {
				want = named(reason.Replay)
			}
			if again := next.run(t); again != want {
				t.Fatalf("after %s, the fixture's chain = %+v, want %+v", got, again, want)
			}
		})
	}

	s := mesh(t)
	if got := s.run(t); got != named(reason.OK) {
		t.Fatalf("Verify = %+v, want OK", got)
	}
	s.times(start+verify.RunMaxAgeMs, end+verify.RunMaxAgeMs)
	if got := s.run(t); got != named(reason.Replay) {
		t.Fatalf("a copy recorded later: Verify = %+v, want REPLAY", got)
	}
}

// handshake returns v5.json's recordedHandshake case name: its request's and reply's bytes, its pin and
// its configured entry.
func handshake(t *testing.T, name string) (request, reply []byte, pin, entry string) {
	t.Helper()
	v5 := vectors.Load(t, "v5.json")
	found := false
	v5.Get("recordedHandshake").Each(func(n string, c vectors.Node) {
		if n != name {
			return
		}
		c = c.With(t)
		request, reply = decode(t, c.Get("requestToken").Str()), decode(t, c.Get("replyToken").Str())
		pin = v5.Get("keys").Get(c.Get("pin").Str()).Get("pub").Str()
		entry, found = c.Get("serverEntry").Str(), true
	})
	if !found {
		t.Fatalf("v5.json has no recordedHandshake case %q", name)
	}
	return request, reply, pin, entry
}

// The limit of the case "entry-key form, limited by the certificate": the certificate's notAfter.
const certNotAfter int64 = 1798761600000

// edit returns the canonical bytes of the object wire holds, its member name set to v, or taken out when v
// is nil.
func edit(t *testing.T, wire []byte, name string, v *json.Value) []byte {
	t.Helper()
	o, err := json.ReadWire(wire)
	if err != nil {
		t.Fatalf("ReadWire: %v", err)
	}
	members := slices.DeleteFunc(o.Members(), func(m json.Member) bool { return m.Name == name })
	if v != nil {
		members = append(members, json.Member{Name: name, Value: *v})
	}
	b, err := json.Wire(json.Obj(members...))
	if err != nil {
		t.Fatalf("Wire: %v", err)
	}
	return b
}

// TestRecordNeverPanics records handshakes that open no attested session, from messages that do not read
// to a pin or an entry that is not the server's. It expects sessions attested at no time, a request only
// when it reads, and the response window of a reply whose server signatures verify, whatever the request,
// and none for any other.
func TestRecordNeverPanics(t *testing.T) {
	request, reply, pin, entry := handshake(t, "entry-key form, limited by the certificate")
	const limit int64 = 4102444800000
	tests := []struct {
		name           string
		request, reply []byte
		pin, entry     string
		limit          *int64
	}{
		{"nothing", nil, nil, "", "", nil},
		{"no request", nil, reply, pin, entry, ptr(limit)},
		{"a request that is null", []byte("null"), reply, pin, entry, ptr(limit)},
		{"a request that is an array", []byte("[]"), reply, pin, entry, ptr(limit)},
		{"no reply", request, nil, pin, entry, nil},
		{"a reply cut short", request, reply[:len(reply)-1], pin, entry, nil},
		{"a reply that is null", request, []byte("null"), pin, entry, nil},
		{"a reply that is a string", request, []byte(`"sess"`), pin, entry, nil},
		{"no pin", request, reply, "", entry, nil},
		{"a pin that is not a key", request, reply, "AAAA", entry, nil},
		{"no entry", request, reply, pin, "", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := offline.Record(tt.request, tt.reply, tt.pin, tt.entry)
			if s.Attested() || s.AttestedAt(certNotAfter) || s.AttestedAt(0) {
				t.Fatal("the session is attested")
			}
			if _, ok := s.Request(); ok != bytes.Equal(tt.request, request) {
				t.Fatalf("Request reads: %t, want %t", ok, !ok)
			}
			got, ok := s.ResponseNotAfter()
			if ok != (tt.limit != nil) || ok && got != *tt.limit {
				t.Fatalf("ResponseNotAfter = %d, %t; want %v", got, ok, tt.limit)
			}
		})
	}
}

// TestZeroRecordedSession checks that the zero RecordedSession is what Record reads when nothing was
// recorded: attested at no time, naming no session, with no request and no response window.
func TestZeroRecordedSession(t *testing.T) {
	var zero offline.RecordedSession
	nothing := offline.Record(nil, nil, "", "")
	for _, s := range []offline.RecordedSession{zero, nothing} {
		if s.Attested() || s.AttestedAt(0) || s.Sess() != "" {
			t.Fatal("the session is attested, or names a session")
		}
		if _, ok := s.Request(); ok {
			t.Fatal("the session has a request")
		}
		if got, ok := s.ResponseNotAfter(); ok {
			t.Fatalf("ResponseNotAfter = %d, want none", got)
		}
	}
}

// TestSess pins the session id: the reply's, read whether or not the session is attested, and "" when the
// reply holds no string there.
func TestSess(t *testing.T) {
	request, reply, pin, entry := handshake(t, "entry-key form, limited by the certificate")
	o, err := json.ReadWire(reply)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := json.Field(o, "sess")
	if got := offline.Record(request, reply, pin, entry).Sess(); got != id.Str() || got == "" {
		t.Fatalf("Sess = %q, want %q", got, id.Str())
	}
	unattested := offline.Record(request, reply, pin, "github-tools")
	if unattested.Attested() || unattested.Sess() != id.Str() {
		t.Fatalf("a session not attested: Sess = %q, want %q", unattested.Sess(), id.Str())
	}
	for name, r := range map[string][]byte{
		"a sess that is a number": edit(t, reply, "sess", ptr(json.I(7))),
		"no sess":                 edit(t, reply, "sess", nil),
		"a reply cut short":       reply[:len(reply)-1],
	} {
		if got := offline.Record(request, r, pin, entry).Sess(); got != "" {
			t.Fatalf("%s: Sess = %q, want none", name, got)
		}
	}
}

// TestResponseNotAfter checks that the response window counts only once the server's signatures over it
// verify: a reply edited in the record and not signed again gives none, as do v5.json's replies with no
// server root and with one another key signed; the keyring's window counts only in the entry-key form.
func TestResponseNotAfter(t *testing.T) {
	request, reply, pin, entry := handshake(t, "server keyring's notAfter")
	const keyringNotAfter int64 = 1767225600000
	if got, ok := offline.Record(request, reply, pin, entry).ResponseNotAfter(); !ok || got != keyringNotAfter {
		t.Fatalf("ResponseNotAfter = %d, %t; want %d", got, ok, keyringNotAfter)
	}
	_, rootless, _, _ := handshake(t, "a reply with no server root: no response limit")
	_, otherRoot, _, _ := handshake(t, "a server root another key signed: no response limit")
	tests := []struct {
		name  string
		reply []byte
	}{
		{"no keyring signature", edit(t, reply, "serverKeyringSig", nil)},
		{"a keyring signature that is null", edit(t, reply, "serverKeyringSig", ptr(json.Null()))},
		{"a keyring window moved", edit(t, reply, "serverKeyringNotAfter", ptr(json.I(4102444800000)))},
		{"a keyring window that is a string", edit(t, reply, "serverKeyringNotAfter", ptr(json.S("1")))},
		{"a server root that is null", edit(t, reply, "serverRoot", ptr(json.Null()))},
		{"a signed reply with no server root", rootless},
		{"a server root another key signed", otherRoot},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, ok := offline.Record(request, tt.reply, pin, entry).ResponseNotAfter(); ok {
				t.Fatalf("ResponseNotAfter = %d, want none", got)
			}
		})
	}
}

// TestRecordedSessionKeepsItsOwn checks that a RecordedSession is a value: changing the bytes it was read
// from, or the request it returns, changes nothing in it.
func TestRecordedSessionKeepsItsOwn(t *testing.T) {
	request, reply, pin, entry := handshake(t, "entry-key form, limited by the certificate")
	s := offline.Record(request, reply, pin, entry)
	if !s.Attested() {
		t.Fatal("the session is not attested")
	}
	clear(reply)
	clear(request)
	req, ok := s.Request()
	if !ok || req.ClientRoot == nil || len(req.ClientKeyring) == 0 {
		t.Fatal("the session has no request, or one with no client root or keyring")
	}
	req.ClientRoot.NotAfter = 0
	clear(req.ClientKeyring)
	again, _ := s.Request()
	if again.ClientRoot.NotAfter == 0 || len(again.ClientKeyring) == 0 {
		t.Fatal("changing the request returned changed the session's")
	}
	if !s.AttestedAt(certNotAfter) || s.AttestedAt(certNotAfter+1) {
		t.Fatal("the session is no longer attested up to its limit and no further")
	}
}

// TestCall pins a recorded call's result in its session: the chain is verified once, and a call that
// verifies is OUTSIDE_SESSION, naming no one and handing nothing over, when its last stamp's ts is past one of the
// session's limits. The time judged is the chain's own: here the origin is inside the limit and nothing else is
// recorded.
func TestCall(t *testing.T) {
	s := offline.Record(handshake(t, "entry-key form, limited by the certificate"))
	tests := []struct {
		name string
		make func(*setup)
		want verify.Result
	}{
		{"a call at the limit", func(c *setup) { c.times(certNotAfter-1000, certNotAfter) }, named(reason.OK)},
		{"a call past the limit", func(c *setup) {
			c.times(certNotAfter-1000, certNotAfter+1)
		}, verify.Result{Reason: reason.OutsideSession}},
		{"a call that fails past the limit", func(c *setup) {
			c.times(certNotAfter-1000, certNotAfter+1)
			c.tamper(1, func(st *stamp.Stamp) { st.Inst = "ord-2" })
		}, named(reason.BadSignature)},
		{"a call on no allowed route past the limit", func(c *setup) {
			c.times(certNotAfter-1000, certNotAfter+1)
			c.send(nil)
		}, named(reason.PathNotAllowed)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mesh(t)
			inSession(c, s)
			tt.make(c)
			in := c.in
			in.Chain = ptr(c.token(t))
			got, ok := c.records.Call(in, c.cfg, s, nil)
			if !ok || bare(t, got) != tt.want {
				t.Fatalf("Call = %+v, %t; want %+v", got, ok, tt.want)
			}
			// The chain was verified once: a call that reached check 11 spent its key.
			again, _ := c.records.Call(in, c.cfg, s, nil)
			spent := tt.want.Reason != reason.BadSignature
			if spent != (again.Reason == reason.Replay) {
				t.Fatalf("the same call again = %+v; spent the first time: %t", again, spent)
			}
		})
	}
}

// inSession makes the chain c builds one of the session s, whose id c.cfg does not name.
func inSession(c *setup, s offline.RecordedSession) {
	for i := range c.stamps {
		c.stamps[i].Sess = s.Sess()
	}
}

// TestCallJudgesInItsSession checks that Call judges the chain in the session it is given, not the one
// cfg.Sess names: a chain of the session verifies whatever cfg.Sess holds, and a chain of another session
// is SESSION_UNKNOWN even when cfg.Sess names the session Call is given.
func TestCallJudgesInItsSession(t *testing.T) {
	s := offline.Record(handshake(t, "entry-key form, limited by the certificate"))
	tests := []struct {
		name string
		make func(c *setup)
		want reason.Code
	}{
		{"a chain of the session, cfg naming another", func(c *setup) { c.cfg.Sess = "sess-1" }, reason.OK},
		{"a chain of the session, cfg naming none", func(c *setup) { c.cfg.Sess = "" }, reason.OK},
		{"a chain of another session, cfg naming the session", func(c *setup) {
			c.cfg.Sess = s.Sess()
			for i := range c.stamps {
				c.stamps[i].Sess = "sess-1"
			}
		}, reason.SessionUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := mesh(t)
			inSession(c, s)
			tt.make(c)
			in := c.in
			in.Chain = ptr(c.token(t))
			got, ok := c.records.Call(in, c.cfg, s, nil)
			if !ok || got.Reason != tt.want {
				t.Fatalf("Call = %+v, %t; want %s", got, ok, tt.want)
			}
		})
	}
}

// TestCallInAnUnsafeSession checks that a call in a session not attested at all has no result, and is not
// verified: the record set spends nothing, so the same chain verifies afterwards.
func TestCallInAnUnsafeSession(t *testing.T) {
	unsafe := offline.Record(handshake(t, "unsafe"))
	c := mesh(t)
	in := c.in
	in.Chain = ptr(c.token(t))
	if got, ok := c.records.Call(in, c.cfg, unsafe, nil); ok || got != (verify.Result{}) {
		t.Fatalf("Call = %+v, %t; want no result", got, ok)
	}
	if got := bare(t, c.records.Verify(in, c.cfg)); got != named(reason.OK) {
		t.Fatalf("Verify after Call = %+v, want OK: Call spent the key", got)
	}
}

// TestRecordSet checks that a record set holds the keys it was made with and every key its chains spend,
// and no other record set's: the zero one and a new one with no keys have spent nothing.
func TestRecordSet(t *testing.T) {
	const key = "rid-1|orders|req"
	sets := map[string]struct {
		records *offline.RecordSet
		code    reason.Code
	}{
		"the zero record set":               {new(offline.RecordSet), reason.OK},
		"a new record set":                  {offline.NewRecordSet(), reason.OK},
		"a record set made with other keys": {offline.NewRecordSet("rid-1|orders|resp", "rid-2|orders|req"), reason.OK},
		"a record set made with the key":    {offline.NewRecordSet("rid-0|gateway|req", key), reason.Replay},
	}
	for name, set := range sets {
		t.Run(name, func(t *testing.T) {
			s := mesh(t)
			s.records = set.records
			if got := s.run(t); got != named(set.code) {
				t.Fatalf("Verify = %+v, want %s", got, set.code)
			}
			if got := s.run(t); got != named(reason.Replay) {
				t.Fatalf("the same chain again: Verify = %+v, want REPLAY", got)
			}
			s.in.NonceKey = ptr("rid-1|orders|req-2")
			if got := s.run(t); got != named(reason.OK) {
				t.Fatalf("a chain with another key: Verify = %+v, want OK", got)
			}
			s.in.NonceKey = ptr(key)
			if got := s.run(t); got != named(reason.Replay) {
				t.Fatalf("the first chain after another: Verify = %+v, want REPLAY", got)
			}
			if got := mesh(t).run(t); got != named(reason.OK) {
				t.Fatalf("in another record set: Verify = %+v, want OK", got)
			}
		})
	}
}

// allowing returns extension settings acting on actsOn and carrying only allowed.
func allowing(t testing.TB, actsOn, allowed []string) verify.Extensions {
	t.Helper()
	e, err := verify.NewExtensionsAllowing(actsOn, allowed)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// acting returns extension settings acting on actsOn and carrying any name.
func acting(t testing.TB, actsOn ...string) verify.Extensions {
	t.Helper()
	e, err := verify.NewExtensions(actsOn)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// example is a block naming the made-up extension example with two items.
func example(t testing.TB) stamp.Block {
	return block(t, map[string][]string{"example": {`{"note":"n1"}`, "7"}})
}

// TestALastBlockRequiringAnExtensionNotActedOnIsOKOffline: check 9c is live only, since a record does not hold
// the actsOn it was checked against live; so a last block is OK here whatever it requires,
// even two names of which only one is acted on, which the live verifier refuses.
func TestALastBlockRequiringAnExtensionNotActedOnIsOKOffline(t *testing.T) {
	for _, requires := range [][]string{{"example"}, {"example", "other"}} {
		s := mesh(t)
		s.attach(t, stamp.EmptyBlock, block(t, nil, requires...))
		s.cfg.Extensions = acting(t, "example")
		if got := s.run(t); got != named(reason.OK) {
			t.Fatalf("requiring %q: Verify = %+v, want OK", requires, got)
		}
	}
}

// TestAnItemAlteredIsExtensionMismatchOffline: check 9a runs offline as live.
func TestAnItemAlteredIsExtensionMismatchOffline(t *testing.T) {
	s := mesh(t)
	s.attach(t, example(t), stamp.EmptyBlock)
	tok, err := stamp.Blocks{block(t, map[string][]string{"example": {`{"note":"n2"}`, "7"}}), stamp.EmptyBlock}.Token()
	if err != nil {
		t.Fatal(err)
	}
	s.in.Blocks = &tok
	if got := s.run(t); got != named(reason.ExtensionMismatch) {
		t.Fatalf("Verify = %+v, want EXTENSION_MISMATCH", got)
	}
}

// TestANameOutsideTheAllowedListIsExtensionNotAllowedOffline: check 9b runs when the offline verifier is given a
// list of its own, and with none every name is carried.
func TestANameOutsideTheAllowedListIsExtensionNotAllowedOffline(t *testing.T) {
	s := mesh(t)
	s.attach(t, block(t, nil, "other"), stamp.EmptyBlock)
	s.cfg.Extensions = allowing(t, []string{"example"}, []string{"example"})
	if got := s.run(t); got != named(reason.ExtensionNotAllowed) {
		t.Fatalf("Verify = %+v, want EXTENSION_NOT_ALLOWED", got)
	}
	s.cfg.Extensions = acting(t, "example")
	if got := s.run(t); got != named(reason.OK) {
		t.Fatalf("with no list: Verify = %+v, want OK", got)
	}
}

// TestOnOKTheOfflineHandOverIsVerified: an OK record hands over, verified, one entry per stamp for each name the
// offline verifier acts on.
func TestOnOKTheOfflineHandOverIsVerified(t *testing.T) {
	s := mesh(t)
	s.attach(t, block(t, map[string][]string{"example": {}}), example(t))
	s.cfg.Extensions = acting(t, "example")
	r := s.full(t)
	if bare(t, r) != named(reason.OK) {
		t.Fatalf("Verify = %+v, want OK", r)
	}
	got, ok := r.HandOver.Under("example")
	want := []verify.StampItems{
		{Svc: "gateway", Named: true, Items: []string{}},
		{Svc: "orders", Named: true, Items: []string{`{"note":"n1"}`, "7"}},
	}
	same := func(a, b verify.StampItems) bool {
		return a.Svc == b.Svc && a.Named == b.Named && slices.Equal(a.Items, b.Items)
	}
	if !r.HandOver.Verified() || !ok || !slices.EqualFunc(got, want, same) {
		t.Fatalf("the hand-over is verified %t, Under(example) = %+v, %t", r.HandOver.Verified(), got, ok)
	}
}

// TestCallRunsTheItemCheckBeforeTheSessionsLimits: an extension's item check runs once the offline order gives OK,
// before the session's limits, so its code beats OUTSIDE_SESSION and names no one; with none the call is
// OUTSIDE_SESSION; and it is never called for a chain that fails (verification.md, Offline verification).
func TestCallRunsTheItemCheckBeforeTheSessionsLimits(t *testing.T) {
	s := offline.Record(handshake(t, "entry-key form, limited by the certificate"))
	var handed []*verify.HandOver
	mismatch := func(h *verify.HandOver) reason.Code {
		handed = append(handed, h)
		return reason.InfluenceMismatch
	}
	for _, tt := range []struct {
		name   string
		items  offline.ItemCheck
		make   func(*setup)
		want   verify.Result
		called bool
	}{
		{"an item check refusing, past the limit", mismatch, nil, verify.Result{Reason: reason.InfluenceMismatch}, true},
		{"no item check, past the limit", nil, nil, verify.Result{Reason: reason.OutsideSession}, false},
		{"an item check, a chain that fails", mismatch, func(c *setup) {
			c.tamper(1, func(st *stamp.Stamp) { st.Inst = "ord-2" })
		}, named(reason.BadSignature), false},
		{"an item check accepting, past the limit", func(h *verify.HandOver) reason.Code {
			handed = append(handed, h)
			return reason.OK
		}, nil, verify.Result{Reason: reason.OutsideSession}, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			handed = nil
			c := mesh(t)
			inSession(c, s)
			c.times(certNotAfter-1000, certNotAfter+1)
			c.cfg.Extensions = acting(t, "example")
			if tt.make != nil {
				tt.make(c)
			}
			in := c.in
			in.Chain = ptr(c.token(t))
			got, ok := c.records.Call(in, c.cfg, s, tt.items)
			if !ok || got != tt.want {
				t.Fatalf("Call = %+v, %t; want %+v", got, ok, tt.want)
			}
			if called := len(handed) == 1; called != tt.called {
				t.Fatalf("the item check was called %d times", len(handed))
			}
			if tt.called && (handed[0] == nil || !handed[0].Verified() || len(handed[0].Names()) != 1) {
				t.Fatalf("the item check was handed %v", handed[0])
			}
		})
	}
}

// TestCallConfigHoldsTheClientsKeyringAndRootAndTheRepliesSession: the config of a call recorded in an attested
// session pins the client's keyring and root from the recorded request with no window of their own, since the
// session's limits judge them, carries the reply's session id, and copies what it is given.
func TestCallConfigHoldsTheClientsKeyringAndRootAndTheRepliesSession(t *testing.T) {
	s := offline.Record(handshake(t, "entry-key form, limited by the certificate"))
	req, ok := s.Request()
	if !ok || req.ClientRoot == nil {
		t.Fatal("the handshake's request does not read, or has no client root")
	}
	origins, run, call := []string{"gateway"}, ptr[int64](10), ptr[int64](20)
	ext := acting(t, "example")
	cfg, ok := s.CallConfig(origins, run, call, ext)
	if !ok {
		t.Fatal("CallConfig is false for an attested session")
	}
	if len(cfg.Keyrings) != 1 || len(cfg.Roots) != 1 {
		t.Fatalf("CallConfig pins %d keyrings and %d roots, want one of each", len(cfg.Keyrings), len(cfg.Roots))
	}
	k, r := cfg.Keyrings[0], cfg.Roots[0]
	if k.NotAfter != math.MaxInt64 || r.NotAfter != math.MaxInt64 {
		t.Fatalf("the members have windows %d and %d, want none", k.NotAfter, r.NotAfter)
	}
	if len(k.Keys) != len(req.ClientKeyring) || len(k.Keys) == 0 {
		t.Fatalf("the keyring has %d keys, the request %d", len(k.Keys), len(req.ClientKeyring))
	}
	for svc, text := range req.ClientKeyring {
		want, err := keys.ParsePublic(text)
		if err != nil {
			t.Fatalf("the request's key for %s: %v", svc, err)
		}
		if got, ok := k.Keys[svc]; !ok || got != want {
			t.Errorf("the keyring does not hold the request's key for %s", svc)
		}
	}
	root, err := req.ClientRoot.Bytes()
	if err != nil || !bytes.Equal(r.Root, root) || r.RootID != req.ClientRoot.RootID {
		t.Fatalf("the root is %x %q, want the request's", r.Root, r.RootID)
	}
	if cfg.Sess != s.Sess() || cfg.Sess == "" || !slices.Equal(cfg.AllowedOrigins, origins) ||
		*cfg.RunMaxAgeMs != 10 || *cfg.CallMaxAgeMs != 20 || !slices.Equal(cfg.Extensions.ActsOn(), []string{"example"}) {
		t.Fatalf("CallConfig = %+v", cfg)
	}
	origins[0], *run, *call = "orders", 11, 21
	if cfg.AllowedOrigins[0] != "gateway" || *cfg.RunMaxAgeMs != 10 || *cfg.CallMaxAgeMs != 20 {
		t.Fatal("CallConfig keeps what it was given by reference")
	}
	none, ok := s.CallConfig(nil, nil, nil, verify.Extensions{})
	if !ok || none.RunMaxAgeMs != nil || none.CallMaxAgeMs != nil {
		t.Fatalf("with no limits, CallConfig = %+v, %t, want limits left to their defaults", none, ok)
	}
}

// TestCallConfigIsFalseForASessionThatIsNotAttested: a call relying on a session not attested at all has no
// result, and no config.
func TestCallConfigIsFalseForASessionThatIsNotAttested(t *testing.T) {
	for _, s := range []offline.RecordedSession{offline.Record(handshake(t, "unsafe")), {}} {
		if cfg, ok := s.CallConfig([]string{"gateway"}, nil, nil, verify.Extensions{}); ok || cfg.Keyrings != nil {
			t.Fatalf("CallConfig = %+v, %t, want none", cfg, ok)
		}
	}
}
