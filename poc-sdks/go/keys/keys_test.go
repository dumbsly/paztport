// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package keys_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/internal/b64"
	"github.com/dumbsly/paztport/poc-sdks/go/internal/vectors"
	"github.com/dumbsly/paztport/poc-sdks/go/keys"
)

// domain is a made-up domain prefix for the tests here: a message kind's own prefix is its package's.
const domain = "paztport-test\n"

// bare returns the base64url of key text s, the part after its suite name: what a leak test searches for, since a
// message that dropped only the suite would still hold it.
func bare(t *testing.T, s string) string {
	t.Helper()
	_, encoded, ok := strings.Cut(s, ".")
	if !ok || encoded == "" {
		t.Fatalf("the text has no suite to cut")
	}
	return encoded
}

// quotes reports whether msg holds the key text s or the base64url after its suite name.
func quotes(t *testing.T, msg, s string) bool {
	t.Helper()
	return strings.Contains(msg, s) || strings.Contains(msg, bare(t, s))
}

// relabel returns key text s under the suite name suite, its bytes unchanged.
func relabel(t *testing.T, s, suite string) string {
	t.Helper()
	return suite + "." + bare(t, s)
}

// TestVectorKeys reads every key v5.json lists, which VectorKey derives from its name: each is a key text in the
// suite ed25519, the public one usable, and the private key's own public key is the one listed.
func TestVectorKeys(t *testing.T) {
	vectors.Load(t, "v5.json").Get("keys").Counted(9).Each(func(name string, k vectors.Node) {
		t.Run(name, func(t *testing.T) {
			k := k.With(t)
			wantPriv, wantPub := vectors.VectorKey(t, name)
			pubText, privText := k.Get("pub").Str(), k.Get("priv").Str()
			if pubText != wantPub || privText != wantPriv {
				t.Fatal("the file's texts are not the ones VectorKey derives")
			}
			pub, err := keys.ParsePublic(pubText)
			if err != nil {
				t.Fatalf("ParsePublic refused it: %v", err)
			}
			if pub.Text() != pubText || pub.Suite() != keys.Ed25519 || !pub.Usable() {
				t.Fatalf("ParsePublic = suite %q, usable %v, text kept %v", pub.Suite(), pub.Usable(), pub.Text() == pubText)
			}
			priv, err := keys.ParsePrivate(privText)
			if err != nil {
				t.Fatalf("ParsePrivate refused it: %v", err)
			}
			if priv.Text() != privText || priv.Suite() != keys.Ed25519 || priv.Public() != pub {
				t.Fatal("ParsePrivate gave another key, or another public key than the file lists")
			}
		})
	})
}

// TestKeyText replays v5.json's keyText: which texts are key texts, and for each that is, its suite and whether
// this SDK can use it. The count is pinned, so a replay of fewer cases than the file holds fails.
func TestKeyText(t *testing.T) {
	cases := vectors.Load(t, "v5.json").Get("keyText")
	if cases.Len() != 34 {
		t.Fatalf("keyText has %d cases, want 34", cases.Len())
	}
	wellFormed, usable := 0, 0
	cases.Each(func(name string, c vectors.Node) {
		t.Run(name, func(t *testing.T) {
			c := c.With(t)
			text, want := c.Get("text").Str(), c.Get("wellFormed").Bool()
			if got := keys.IsKeyText(text); got != want {
				t.Fatalf("IsKeyText = %v, want %v", got, want)
			}
			pub, err := keys.ParsePublic(text)
			if (err == nil) != want {
				t.Fatalf("ParsePublic error = %v, want one exactly when the text is malformed", err)
			}
			if !want {
				if c.Has("suite") || c.Has("usable") {
					t.Fatal("a malformed case states a suite or usable")
				}
				if pub != (keys.Public{}) || pub.Usable() {
					t.Fatal("ParsePublic gave a key for a malformed text")
				}
				if _, err := keys.ParsePrivate(text); err == nil {
					t.Fatal("ParsePrivate accepted a malformed text")
				}
				return
			}
			wellFormed++
			if got, want := pub.Suite(), c.Get("suite").Str(); got != want {
				t.Fatalf("Suite = %q, want %q", got, want)
			}
			if got, want := pub.Usable(), c.Get("usable").Bool(); got != want {
				t.Fatalf("Usable = %v, want %v", got, want)
			}
			if pub.Usable() {
				usable++
			}
			if pub.Text() != text {
				t.Fatal("Text is not the text read")
			}
		})
	})
	if wellFormed == 0 || usable == 0 || usable == wellFormed || wellFormed == cases.Len() {
		t.Fatalf("keyText holds %d well-formed and %d usable of %d: one kind is missing", wellFormed, usable, cases.Len())
	}
}

// TestKeyTextGrammar holds IsKeyText to the grammar where the vectors' cases are few: every length of suite name
// up to the limit and one past it, and every byte around the dot.
func TestKeyTextGrammar(t *testing.T) {
	for n := 1; n <= 33; n++ {
		text := strings.Repeat("a", n) + ".AA"
		if got := keys.IsKeyText(text); got != (n <= 32) {
			t.Errorf("a suite name of %d characters: IsKeyText = %v", n, got)
		}
	}
	for c := 0; c < 256; c++ {
		ok := 'a' <= c && c <= 'z' || '0' <= c && c <= '9'
		if got := keys.IsKeyText(string([]byte{byte(c)}) + ".AA"); got != ok {
			t.Errorf("a suite name of the byte %#x: IsKeyText = %v, want %v", c, got, ok)
		}
		if got := keys.IsKeyText("a" + string([]byte{byte(c)}) + "b.AA"); got != (ok || c == '-') {
			t.Errorf("the byte %#x inside a suite name: IsKeyText = %v", c, got)
		}
	}
}

// TestPublicKeysCompareAsText checks that two keys are equal exactly when their texts are: the same bytes under
// two suites are two keys, and a key equals itself read again.
func TestPublicKeysCompareAsText(t *testing.T) {
	_, text := vectors.VectorKey(t, "pi")
	a, _ := keys.ParsePublic(text)
	again, _ := keys.ParsePublic(text)
	other, err := keys.ParsePublic(relabel(t, text, "mldsa44"))
	if err != nil {
		t.Fatalf("the relabelled key does not read: %v", err)
	}
	if a != again {
		t.Error("a key is not equal to itself read again")
	}
	if a == other || other.Usable() || other.Suite() != "mldsa44" {
		t.Error("the same bytes under another suite are the same key, or usable")
	}
}

// TestParsePrivateRefuses holds ParsePrivate to its three refusals, each of a text that differs from a good key
// in one way, and to the exact PKCS#8 layout. No refusal quotes the text.
func TestParsePrivateRefuses(t *testing.T) {
	privText, pubText := vectors.VectorKey(t, "pi")
	pkcs8 := decode(t, bare(t, privText))
	for _, c := range []struct {
		name, text, want string
	}{
		{"no suite, as an earlier wire version wrote it", bare(t, privText), "not a key text"},
		{"another suite's name", relabel(t, privText, "mldsa44"), "does not implement"},
		{"a public key's text", pubText, "not a private key"},
		{"47 bytes", keys.Ed25519 + "." + b64.Encode(pkcs8[:47]), "not a private key"},
		{"49 bytes", keys.Ed25519 + "." + b64.Encode(append(clone(pkcs8), 0)), "not a private key"},
		{"version 1", keys.Ed25519 + "." + b64.Encode(with(pkcs8, 4, 0x01)), "not a private key"},
		{"the X448 algorithm", keys.Ed25519 + "." + b64.Encode(with(pkcs8, 11, 0x71)), "not a private key"},
		{"a 33-byte inner octet string", keys.Ed25519 + "." + b64.Encode(with(pkcs8, 15, 0x21)), "not a private key"},
		{"padded", privText + "=", "not a key text"},
		{"a trailing newline", privText + "\n", "not a key text"},
	} {
		t.Run(c.name, func(t *testing.T) {
			key, err := keys.ParsePrivate(c.text)
			if err == nil {
				t.Fatal("ParsePrivate accepted it")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("ParsePrivate = %v, want a refusal saying %q", err, c.want)
			}
			if quotes(t, err.Error(), privText) || quotes(t, err.Error(), pubText) {
				t.Fatalf("the refusal quotes the key: %v", err)
			}
			if !key.IsZero() {
				t.Fatal("a refusal came with a key")
			}
		})
	}
}

// TestPublicBytesAreHeldToRuleOne holds a public key to the exact 44-byte layout: each text here is a key text,
// so it reads, and is not usable.
func TestPublicBytesAreHeldToRuleOne(t *testing.T) {
	privText, pubText := vectors.VectorKey(t, "pi")
	spki := decode(t, bare(t, pubText))
	for _, c := range []struct {
		name string
		der  []byte
	}{
		{"43 bytes", spki[:43]},
		{"45 bytes", append(clone(spki), 0)},
		{"the prefix alone", spki[:12]},
		{"the X448 algorithm", with(spki, 8, 0x71)},
		{"a bit string with unused bits", with(spki, 11, 0x01)},
		{"a longer outer length", with(spki, 1, 0x2b)},
		{"a private key", decode(t, bare(t, privText))},
	} {
		t.Run(c.name, func(t *testing.T) {
			pub, err := keys.ParsePublic(keys.Ed25519 + "." + b64.Encode(c.der))
			if err != nil {
				t.Fatalf("ParsePublic refused a well-formed key text: %v", err)
			}
			if pub.Usable() {
				t.Fatal("the key is usable")
			}
		})
	}
}

// leaks reports how out, something printed or encoded, gives away the private key whose key text is privText,
// or "" when it does not: the key's base64url with or without its suite name, or the first eight bytes of its
// seed as any verb, or base64, would write them.
func leaks(t *testing.T, out, privText string) string {
	t.Helper()
	if strings.Contains(out, bare(t, privText)) {
		return "the key text"
	}
	seed := decode(t, bare(t, privText))[16:]
	for _, verb := range []string{"%v", "%d", "%x", "%X", "% x", "%#x", "%b", "%08b", "%o", "%c", "%q", "%U", "%s"} {
		needle := strings.Trim(fmt.Sprintf(verb, seed[:8]), "[]")
		if len(needle) >= 8 && strings.Contains(out, needle) {
			return "the seed's bytes as " + verb + " writes them"
		}
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding} {
		if strings.Contains(out, enc.EncodeToString(seed[:9])) {
			return "the seed's bytes in base64"
		}
	}
	return ""
}

// hidden holds a private key in an unexported field, as the processor's material and a partner's sessions do:
// fmt reads such a field by reflection and calls none of the value's methods.
type hidden struct {
	key keys.Private
	pub keys.Public
}

// shown holds one in an exported field, where fmt calls the value's Format.
type shown struct {
	Key keys.Private
}

// TestNoPrintWritesAPrivateKey prints and encodes a private key every way the standard library offers, held
// every way a program holds one, and finds nothing of its text or its seed in what is written: by each fmt
// verb, %p among them; by value and by pointer; alone, in a struct's exported field and in an unexported one, in
// a slice, a map and an array; through fmt.Sprint, Sprintln and Errorf; through encoding/json and encoding/gob;
// and through both of log/slog's handlers.
func TestNoPrintWritesAPrivateKey(t *testing.T) {
	privText, _ := vectors.VectorKey(t, "pi")
	priv, err := keys.ParsePrivate(privText)
	if err != nil {
		t.Fatal(err)
	}
	if leaks(t, "x "+privText+" y", privText) == "" || leaks(t, fmt.Sprint(decode(t, bare(t, privText))[16:]), privText) == "" {
		t.Fatal("the leak check does not find the key text, or the seed printed as bytes")
	}
	h := hidden{key: priv, pub: priv.Public()}
	holders := map[string]any{
		"the key":                         priv,
		"a pointer to it":                 &priv,
		"an exported field":               shown{priv},
		"a pointer to an exported field":  &shown{priv},
		"an unexported field":             h,
		"a pointer to an unexported one":  &h,
		"a slice":                         []keys.Private{priv},
		"a slice of unexported holders":   []hidden{h},
		"a map":                           map[string]keys.Private{"pi": priv},
		"a map of unexported holders":     map[string]hidden{"pi": h},
		"an array":                        [1]keys.Private{priv},
		"an array of unexported holders":  [1]hidden{h},
		"a pointer to an array":           &[1]keys.Private{priv},
		"an interface in a struct":        struct{ v any }{priv},
		"a nested unexported holder":      struct{ inner hidden }{h},
		"a pointer inside an unexported":  struct{ p *keys.Private }{&priv},
		"a stamper-shaped struct pointer": &struct{ Key keys.Private }{priv},
	}
	verbs := []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%b", "%o", "%c", "%U", "%T", "%e", "% x",
		"%#x", "%08b", "%p", "%t", "%g", "%O", "%!"}
	for name, v := range holders {
		for _, verb := range verbs {
			if how := leaks(t, fmt.Sprintf(verb, v), privText); how != "" {
				t.Errorf("%s of %s writes %s", verb, name, how)
			}
		}
		for path, out := range map[string]string{
			"fmt.Sprint":   fmt.Sprint(v),
			"fmt.Sprintln": fmt.Sprintln(v),
			"fmt.Errorf":   fmt.Errorf("the key is %v, %+v, %s", v, v, v).Error(),
			"fmt.Append":   string(fmt.Append(nil, v)),
		} {
			if how := leaks(t, out, privText); how != "" {
				t.Errorf("%s of %s writes %s", path, name, how)
			}
		}
		if b, err := json.Marshal(v); err == nil {
			if how := leaks(t, string(b), privText); how != "" {
				t.Errorf("encoding/json of %s writes %s", name, how)
			}
		}
		var gobbed bytes.Buffer
		if err := gob.NewEncoder(&gobbed).Encode(v); err == nil {
			// gob writes bytes, not text: the seed itself, and the text, are looked for as they are.
			seed := decode(t, bare(t, privText))[16:]
			if bytes.Contains(gobbed.Bytes(), seed[:8]) || bytes.Contains(gobbed.Bytes(), []byte(bare(t, privText))) {
				t.Errorf("encoding/gob of %s writes the key", name)
			}
		}
		for handler, make := range map[string]func(*bytes.Buffer) slog.Handler{
			"slog's text handler": func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
			"slog's JSON handler": func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
		} {
			var logged bytes.Buffer
			log := slog.New(make(&logged))
			log.Info("a key", "key", v)
			log.Info(fmt.Sprintf("a key %v", v), slog.Any("key", v), slog.Group("g", slog.Any("key", v)))
			if how := leaks(t, logged.String(), privText); how != "" {
				t.Errorf("%s, given %s, writes %s", handler, name, how)
			}
		}
	}
	// The readable form, where fmt calls the key's methods: the suite alone.
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x"} {
		if got := fmt.Sprintf(verb, priv); got != "keys.Private(ed25519)" {
			t.Errorf("%s of a private key prints %q", verb, got)
		}
		if got := fmt.Sprintf(verb, priv.Public()); got != "keys.Public(ed25519)" {
			t.Errorf("%s of a public key prints %q", verb, got)
		}
	}
	// A public key's text is no secret, and a struct that holds one in an unexported field prints it, as the
	// type's comment says: this pins what is so, so that the comment stays true.
	_, pubText := vectors.VectorKey(t, "pi")
	if !strings.Contains(fmt.Sprintf("%v", h), bare(t, pubText)) {
		t.Error("a public key in an unexported field is no longer printed: its type's comment says it is")
	}
	if strings.Contains(fmt.Sprintf("%v %+v %#v", shown{priv}, []keys.Public{priv.Public()}, priv.Public()), bare(t, pubText)) {
		t.Error("a public key printed through its own Format writes its text")
	}
}

// TestTheZeroPrivateKey is no key: IsZero says so, it has no text or public key, and nothing signs with it.
func TestTheZeroPrivateKey(t *testing.T) {
	var zero keys.Private
	if !zero.IsZero() || zero.Text() != "" || zero.Suite() != "" || zero.Public() != (keys.Public{}) {
		t.Fatal("the zero Private is not empty")
	}
	if got := fmt.Sprint(zero); got != "keys.Private()" {
		t.Errorf("the zero Private prints %q", got)
	}
	privText, _ := vectors.VectorKey(t, "pi")
	if priv, err := keys.ParsePrivate(privText); err != nil || priv.IsZero() {
		t.Fatalf("a key read from its text is zero: %v", err)
	}
}

// TestASignatureUnderAnotherKindsPrefixDoesNotVerify signs one body under one message kind's real prefix and
// offers it under another's, with the same key and the same body: the prefix is the one thing that differs, so
// a verifier that took any kind's prefix for its own would accept each.
func TestASignatureUnderAnotherKindsPrefixDoesNotVerify(t *testing.T) {
	privText, _ := vectors.VectorKey(t, "pi")
	priv, _ := keys.ParsePrivate(privText)
	prefixes := []string{"paztport-stamp\n", "paztport-root\n", "paztport-keyring\n", "paztport-reply-cert\n",
		"paztport-session-reply\n", "paztport-event\n"}
	body := []byte(`{"body":1}`)
	for _, signed := range prefixes {
		sig, err := keys.Sign(priv, signed, body)
		if err != nil {
			t.Fatal(err)
		}
		for _, offered := range prefixes {
			if got := keys.Verify(priv.Public(), offered, body, sig); got != (offered == signed) {
				t.Errorf("signed under %q, offered under %q: Verify = %v", signed, offered, got)
			}
		}
	}
}

// TestGenerate makes keys in the suite ed25519 that read back as themselves and sign.
func TestGenerate(t *testing.T) {
	a, err := keys.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	b, err := keys.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	if a.IsZero() || b.IsZero() || a.Public() == b.Public() || a.Text() == b.Text() {
		t.Fatal("Generate gave one key twice")
	}
	if !strings.HasPrefix(a.Text(), "ed25519.MC4CAQAwBQYDK2VwBCIEI") ||
		!strings.HasPrefix(a.Public().Text(), "ed25519.MCowBQYDK2VwAyEA") || !a.Public().Usable() {
		t.Fatal("a generated key is not an ed25519 key text over the PKCS#8 and SPKI layouts")
	}
	again, err := keys.ParsePrivate(a.Text())
	if err != nil || again.Text() != a.Text() || again.Public() != a.Public() {
		t.Fatalf("a generated key does not read back as itself: %v", err)
	}
	sig, err := keys.Sign(a, domain, []byte("body"))
	if err != nil || !keys.Verify(a.Public(), domain, []byte("body"), sig) {
		t.Fatalf("a generated key does not sign for its public key: %v", err)
	}
	if keys.Verify(b.Public(), domain, []byte("body"), sig) {
		t.Fatal("a signature verified under another key")
	}
}

// TestLoad reads key files, trimming the whitespace around the one value each holds, and refuses a file whose
// value is not what it must be, naming the file and never quoting it.
func TestLoad(t *testing.T) {
	privText, pubText := vectors.VectorKey(t, "pi")
	dir := t.TempDir()
	keyFile := write(t, dir, "pi.key", "\r\n\t "+privText+"\r\n\t ")
	pinFile := write(t, dir, "policy.pub", " "+pubText+"\n")

	got, err := keys.LoadPrivate(keyFile)
	if err != nil {
		t.Fatalf("LoadPrivate: %v", err)
	}
	if got.Text() != privText || got.Public().Text() != pubText {
		t.Fatal("LoadPrivate gave another key")
	}
	pin, err := keys.LoadPin(pinFile)
	if err != nil {
		t.Fatalf("LoadPin: %v", err)
	}
	if pin != pubText {
		t.Fatalf("LoadPin did not give the trimmed text")
	}

	// Only space, tab, line feed and carriage return are trimmed: a key beside any other whitespace, such as
	// a vertical tab or U+00A0, is not that key, so neither reader takes it.
	for name, around := range map[string]string{
		"a vertical tab":    "\x0b",
		"a form feed":       "\x0c",
		"U+00A0":            "\xc2\xa0",
		"U+0085":            "\xc2\x85",
		"U+3000":            "\xe3\x80\x80",
		"a byte order mark": "\xef\xbb\xbf",
	} {
		if _, err := keys.LoadPrivate(write(t, dir, "around.key", around+privText+around)); err == nil {
			t.Errorf("LoadPrivate read a key surrounded by %s", name)
		}
		if _, err := keys.LoadPin(write(t, dir, "around.pub", around+pubText+"\n")); err == nil {
			t.Errorf("LoadPin read a pin after %s", name)
		}
	}

	// A pin is read by its grammar alone: a key in a suite this SDK does not build, or whose bytes are not a
	// key, is a pin, under which nothing verifies.
	for name, text := range map[string]string{
		"another suite":         relabel(t, pubText, "mldsa44"),
		"bytes that are no key": "ed25519.AAAA",
	} {
		if pin, err := keys.LoadPin(write(t, dir, "odd.pub", text+"\n")); err != nil || pin != text {
			t.Errorf("LoadPin of %s = %v; want the text", name, err)
		}
	}

	refusals := []struct {
		name, file, text string
		load             func(string) error
		want             string
	}{
		{"a pin with no suite, as an earlier wire version wrote it", "old.pub", bare(t, pubText), loadPin, "earlier wire version"},
		{"a pin that is not a key", "words.pub", "not a key", loadPin, "not a key text"},
		{"an empty pin", "empty.pub", "\n", loadPin, "not a key text"},
		{"a private key with no suite, as an earlier wire version wrote it", "old.key", bare(t, privText), loadPrivate,
			"earlier wire version"},
		{"a private key in another suite", "pq.key", relabel(t, privText, "mldsa44"), loadPrivate, "does not implement"},
		{"a public key where the private key belongs", "pub.key", pubText, loadPrivate, "not a private key"},
	}
	for _, c := range refusals {
		t.Run(c.name, func(t *testing.T) {
			file := write(t, dir, c.file, c.text)
			err := c.load(file)
			if err == nil {
				t.Fatal("the file was read")
			}
			if !strings.Contains(err.Error(), file) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("the refusal %q does not name the file and say %q", err, c.want)
			}
			if quotes(t, err.Error(), privText) || quotes(t, err.Error(), pubText) || strings.Contains(err.Error(), "not a key\"") {
				t.Fatalf("the refusal quotes the file: %v", err)
			}
		})
	}

	missing := filepath.Join(dir, "missing.key")
	if _, err := keys.LoadPrivate(missing); !errors.Is(err, fs.ErrNotExist) ||
		!strings.HasPrefix(err.Error(), "paztport keys: can't read the key file: ") {
		t.Fatalf("LoadPrivate of a missing file = %v, want the package's prefix and fs.ErrNotExist", err)
	}
	if _, err := keys.LoadPin(missing); !errors.Is(err, fs.ErrNotExist) ||
		!strings.HasPrefix(err.Error(), "paztport keys: can't read the pin file: ") {
		t.Fatalf("LoadPin of a missing file = %v, want the package's prefix and fs.ErrNotExist", err)
	}
}

func loadPin(file string) error {
	_, err := keys.LoadPin(file)
	return err
}

func loadPrivate(file string) error {
	_, err := keys.LoadPrivate(file)
	return err
}

// TestSignedBytes pins the layout: the domain prefix, the suite's name, one line feed, the body, and nothing
// else, whatever the body holds.
func TestSignedBytes(t *testing.T) {
	got := keys.SignedBytes("paztport-stamp\n", "ed25519", []byte(`{"v":5}`))
	if want := "paztport-stamp\ned25519\n{\"v\":5}"; string(got) != want {
		t.Fatalf("SignedBytes = %q, want %q", got, want)
	}
	if got := keys.SignedBytes("d\n", "ed25519-mldsa44", nil); string(got) != "d\ned25519-mldsa44\n" {
		t.Fatalf("SignedBytes with no body = %q", got)
	}
	body := []byte("body")
	out := keys.SignedBytes("d\n", "s", body)
	out[len(out)-1] = 'X'
	if string(body) != "body" {
		t.Fatal("SignedBytes shares the body's memory")
	}
}

// TestSignVerify signs and verifies through the suite, and holds the signed bytes to the suite line: Sign's
// signature is the bare Ed25519 signature over SignedBytes, and each negative differs from the good call in one
// thing.
func TestSignVerify(t *testing.T) {
	privText, pubText := vectors.VectorKey(t, "pi")
	priv, err := keys.ParsePrivate(privText)
	if err != nil {
		t.Fatal(err)
	}
	pub := priv.Public()
	body := []byte("paztport")
	sig, err := keys.Sign(priv, domain, body)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if want := vectors.RawSign(t, "pi", keys.SignedBytes(domain, keys.Ed25519, body)); !bytes.Equal(sig, want) {
		t.Fatal("Sign is not the Ed25519 signature over the domain, the suite line and the body")
	}
	if !keys.Verify(pub, domain, body, sig) {
		t.Fatal("Verify refused a good signature")
	}
	if keys.Verify(pub, domain, []byte("paztporT"), sig) {
		t.Error("Verify accepted a signature over another body")
	}
	if keys.Verify(pub, "paztport-other\n", body, sig) {
		t.Error("Verify accepted a signature under another domain")
	}

	// Signed as an earlier wire version signed: the same domain and body with no suite line, and nothing else
	// changed.
	old := vectors.RawSign(t, "pi", append([]byte(domain), body...))
	if keys.Verify(pub, domain, body, old) {
		t.Error("Verify accepted a signature over the bytes with no suite line")
	}
	// The same bytes with the suite line, as a control: the fault above is the missing line alone.
	if !keys.Verify(pub, domain, body, vectors.RawSign(t, "pi", append([]byte(domain+"ed25519\n"), body...))) {
		t.Fatal("the control signature, over the bytes with the suite line, does not verify")
	}

	// A key that holds pi's bytes under a suite this SDK does not build verifies nothing: neither the signature
	// made over the bytes that name that suite, which a verifier that tried the bytes as an Ed25519 key under
	// the key's own suite line would accept, nor the genuine one over the bytes that name ed25519, which a
	// verifier that dropped the key's suite name would.
	other, err := keys.ParsePublic(relabel(t, pubText, "mldsa44"))
	if err != nil {
		t.Fatal(err)
	}
	overOtherLine := vectors.RawSign(t, "pi", keys.SignedBytes(domain, "mldsa44", body))
	if keys.Verify(other, domain, body, overOtherLine) {
		t.Error("Verify accepted a signature over the unknown suite's line under the relabelled key")
	}
	if keys.Verify(other, domain, body, sig) {
		t.Error("Verify accepted the ed25519 signature under the relabelled key")
	}
	// And the genuine key refuses the signature over the other suite's line: the suite line is signed.
	if keys.Verify(pub, domain, body, overOtherLine) {
		t.Error("Verify accepted a signature over another suite's line under the ed25519 key")
	}

	for _, s := range [][]byte{nil, {}, sig[:63], append(bytes.Clone(sig), 0), make([]byte, 63)} {
		if keys.Verify(pub, domain, body, s) {
			t.Errorf("Verify accepted a %d-byte signature", len(s))
		}
	}
	short, err := keys.ParsePublic("ed25519." + bare(t, pubText)[:42] + "A")
	if err != nil || short.Usable() {
		t.Fatalf("the short key reads %v and is usable %v", err, short.Usable())
	}
	if keys.Verify(short, domain, body, sig) || keys.Verify(keys.Public{}, domain, body, sig) ||
		keys.Verify(keys.Public{}, "", nil, nil) {
		t.Error("Verify accepted a signature under a key that is not a key")
	}
	if s, err := keys.Sign(keys.Private{}, domain, body); err == nil {
		t.Errorf("Sign signed with no key: %x", s)
	}
}

// TestSignIsEd25519 holds Sign to pure Ed25519 over the signed bytes by the standard library's own verify, so
// the suite's signer is not checked only against itself.
func TestSignIsEd25519(t *testing.T) {
	privText, pubText := vectors.VectorKey(t, "orders")
	priv, _ := keys.ParsePrivate(privText)
	sig, err := keys.Sign(priv, domain, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}
	a := ed25519.PublicKey(decode(t, bare(t, pubText))[12:])
	if !ed25519.Verify(a, []byte(domain+"ed25519\nx"), sig) {
		t.Fatal("Sign's signature is not Ed25519 over the domain, the suite line and the body")
	}
}

// TestRawSignOverTheSignedBytesIsSign is the control for the tests' raw signer, vectors.RawSign: the tests that
// use it expect refusals, so a raw signer that had drifted would leave them passing for the wrong reason. Over
// the bytes the SDK itself signs it gives the SDK's own signature, which verifies, and over the bytes naming
// another suite, or none, it gives another, which does not.
func TestRawSignOverTheSignedBytesIsSign(t *testing.T) {
	privText, pubText := vectors.VectorKey(t, "orders")
	priv, _ := keys.ParsePrivate(privText)
	pub, _ := keys.ParsePublic(pubText)
	body := []byte(`{"a":1}`)
	own, err := keys.Sign(priv, domain, body)
	if err != nil {
		t.Fatal(err)
	}
	raw := vectors.RawSign(t, "orders", keys.SignedBytes(domain, keys.Ed25519, body))
	if !bytes.Equal(raw, own) || !keys.Verify(pub, domain, body, raw) {
		t.Fatal("RawSign over the SDK's signed bytes is not the SDK's signature")
	}
	for _, other := range [][]byte{keys.SignedBytes(domain, "mldsa44", body), []byte(domain + string(body))} {
		sig := vectors.RawSign(t, "orders", other)
		if bytes.Equal(sig, own) || keys.Verify(pub, domain, body, sig) {
			t.Fatalf("RawSign over %q gives a signature the SDK takes", other)
		}
	}
}

func decode(t *testing.T, s string) []byte {
	t.Helper()
	b, err := b64.Decode(s)
	if err != nil {
		t.Fatalf("not base64url: %v", err)
	}
	return b
}

func clone(b []byte) []byte {
	return append([]byte(nil), b...)
}

// with returns a copy of b whose byte i is c.
func with(b []byte, i int, c byte) []byte {
	b = clone(b)
	b[i] = c
	return b
}

func write(t *testing.T, dir, name, text string) string {
	t.Helper()
	file := filepath.Join(dir, name)
	if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}
