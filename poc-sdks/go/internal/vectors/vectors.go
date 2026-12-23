// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package vectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"
	"unicode/utf8"
)

// Kind is the kind of JSON value a Node holds.
type Kind int

// The kinds of JSON value.
const (
	Null Kind = iota
	Bool
	Number
	String
	Array
	Object
)

// String returns the kind's name, as a failure message gives it.
func (k Kind) String() string {
	switch k {
	case Null:
		return "null"
	case Bool:
		return "a boolean"
	case Number:
		return "a number"
	case String:
		return "a string"
	case Array:
		return "an array"
	case Object:
		return "an object"
	}
	return "Kind(" + strconv.Itoa(int(k)) + ")"
}

// Node is one value in a vector file, with the test it reports failures to. Nodes come from Load; the
// zero Node is not one.
type Node struct {
	t testing.TB
	v *value
}

// value is a read value. Values are shared between Nodes and never change once read.
type value struct {
	path  string // where the value sits, for failure messages, such as json.json.base64url[3].text
	raw   []byte // the value's exact text in the file
	kind  Kind
	names []string // an object's member names, in file order
	kids  []*value // an object's member values or an array's items, in file order
}

// Load returns the root of vector file file (such as "v5.json"), found in the poc-sdks/spec/vectors
// directory at or above the working directory. It fails t if the file cannot be read, is not JSON, or
// repeats a member name in an object.
func Load(t testing.TB, file string) Node {
	t.Helper()
	v, err := tree(file)
	if err != nil {
		t.Fatalf("vectors: %v", err)
	}
	return Node{t, v}
}

var (
	treesMu sync.Mutex
	trees   = map[string]*value{} // each file read once per test binary
)

func tree(file string) (*value, error) {
	treesMu.Lock()
	defer treesMu.Unlock()
	if v, ok := trees[file]; ok {
		return v, nil
	}
	dir, err := directory()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(dir, file))
	if err != nil {
		return nil, err
	}
	v, err := parse(file, b)
	if err != nil {
		return nil, err
	}
	trees[file] = v
	return v, nil
}

// directory returns poc-sdks/spec/vectors in the nearest directory at or above the working directory that
// holds one.
func directory() (string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		candidate := filepath.Join(dir, "poc-sdks", "spec", "vectors")
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate, nil
		}
		up := filepath.Dir(dir)
		if up == dir {
			return "", errors.New("no poc-sdks/spec/vectors at or above the working directory")
		}
		dir = up
	}
}

// Counted returns n, an array or an object, failing the test unless it holds exactly want items or members: a
// replay pins each section's size with it, so that a section that shrank, or gained cases the replay does not
// know of, fails the replay and is not passed over.
func (n Node) Counted(want int) Node {
	n.t.Helper()
	if got := n.Len(); got != want {
		n.t.Fatalf("vectors: %s holds %d, want %d", n.v.path, got, want)
	}
	return n
}

// With returns n reporting its failures to t. A subtest calls it on the Nodes it reads, because a Node
// fails the test that loaded it, and a subtest must not stop its parent.
func (n Node) With(t testing.TB) Node {
	return Node{t, n.v}
}

// Kind returns the kind of value n holds.
func (n Node) Kind() Kind {
	return n.v.kind
}

// Raw returns n's exact text in the file: for an object member, the text after the colon, without the
// whitespace around it.
func (n Node) Raw() []byte {
	return slices.Clone(n.v.raw)
}

// Has reports whether object n has a member called name. It fails the test if n is not an object.
func (n Node) Has(name string) bool {
	n.t.Helper()
	n.want(Object)
	return slices.Contains(n.v.names, name)
}

// Get returns the member of object n called name. It fails the test if n is not an object or has no such
// member; Has asks first, without failing when the member is absent.
func (n Node) Get(name string) Node {
	n.t.Helper()
	n.want(Object)
	i := slices.Index(n.v.names, name)
	if i < 0 {
		n.t.Fatalf("vectors: %s has no member %q", n.v.path, name)
	}
	return n.kid(i)
}

// Names returns the member names of object n, in the order the file gives them. It fails the test if n
// is not an object.
func (n Node) Names() []string {
	n.t.Helper()
	n.want(Object)
	return slices.Clone(n.v.names)
}

// Index returns item i of array n. It fails the test if n is not an array or has no item i.
func (n Node) Index(i int) Node {
	n.t.Helper()
	n.want(Array)
	if i < 0 || i >= len(n.v.kids) {
		n.t.Fatalf("vectors: %s has %d items, so no item %d", n.v.path, len(n.v.kids), i)
	}
	return n.kid(i)
}

// Len returns the number of items of array n or members of object n. It fails the test if n is neither.
func (n Node) Len() int {
	n.t.Helper()
	if n.v.kind != Array && n.v.kind != Object {
		n.t.Fatalf("vectors: %s is %v, not an array or an object", n.v.path, n.v.kind)
	}
	return len(n.v.kids)
}

// Each calls f for each member of object n with its name, or for each item of array n, in file order.
// An item's name is its own "name" member when it is an object holding a string of that name, as a case
// is, and its index otherwise, so f can pass the name to t.Run. Each fails the test if n is neither.
func (n Node) Each(f func(name string, n Node)) {
	n.t.Helper()
	switch n.v.kind {
	case Object:
		for i, name := range n.v.names {
			f(name, n.kid(i))
		}
	case Array:
		for i := range n.v.kids {
			item := n.kid(i)
			f(item.caseName(i), item)
		}
	default:
		n.t.Fatalf("vectors: %s is %v, not an array or an object", n.v.path, n.v.kind)
	}
}

func (n Node) caseName(i int) string {
	if n.v.kind == Object {
		if j := slices.Index(n.v.names, "name"); j >= 0 && n.v.kids[j].kind == String {
			return unquote(n.v.kids[j].raw)
		}
	}
	return strconv.Itoa(i)
}

// Str returns the text of string n, with an escaped lone surrogate as its WTF-8 bytes (see the package
// documentation). It fails the test if n is not a string.
func (n Node) Str() string {
	n.t.Helper()
	n.want(String)
	return unquote(n.v.raw)
}

// Int returns the value of number n. It fails the test if n is not a number, or is one written with a
// fraction or an exponent, such as 1.5 or 1798761600000.0, or does not fit an int64.
func (n Node) Int() int64 {
	n.t.Helper()
	n.want(Number)
	i, err := strconv.ParseInt(string(n.v.raw), 10, 64)
	if err != nil {
		n.t.Fatalf("vectors: %s is %s, not an int64", n.v.path, n.v.raw)
	}
	return i
}

// Bool returns the value of boolean n. It fails the test if n is not a boolean.
func (n Node) Bool() bool {
	n.t.Helper()
	n.want(Bool)
	return n.v.raw[0] == 't'
}

// Strs returns the strings of array n, in order. It fails the test if n is not an array or holds an item
// that is not a string.
func (n Node) Strs() []string {
	n.t.Helper()
	n.want(Array)
	out := make([]string, len(n.v.kids))
	for i := range out {
		out[i] = n.kid(i).Str()
	}
	return out
}

// Hex returns the bytes hex string n holds. It fails the test if n is not a string of hex digits.
func (n Node) Hex() []byte {
	n.t.Helper()
	b, err := hex.DecodeString(n.Str())
	if err != nil {
		n.t.Fatalf("vectors: %s is not hex: %v", n.v.path, err)
	}
	return b
}

// IsNull reports whether n is null.
func (n Node) IsNull() bool {
	return n.v.kind == Null
}

// Member is an object member Rewrite adds: its name, and its JSON text.
type Member struct {
	Name string
	Text string
}

// Rewrite returns object n with the members named in drop left out and add's members after the rest, in
// the order given, read again as one value, so that a test can give a case an input no committed case
// carries. The members kept keep their text. It fails the test if n is not an object, or the new text does
// not read, as when a name is given twice.
func (n Node) Rewrite(drop []string, add ...Member) Node {
	n.t.Helper()
	n.want(Object)
	var b bytes.Buffer
	sep := ""
	member := func(name string, text []byte) {
		quoted, err := json.Marshal(name)
		if err != nil {
			n.t.Fatalf("vectors: the member name %q: %v", name, err)
		}
		b.WriteString(sep)
		b.Write(quoted)
		b.WriteByte(':')
		b.Write(text)
		sep = ","
	}
	b.WriteByte('{')
	for i, name := range n.v.names {
		if !slices.Contains(drop, name) {
			member(name, n.v.kids[i].raw)
		}
	}
	for _, m := range add {
		member(m.Name, []byte(m.Text))
	}
	b.WriteByte('}')
	v, err := parse(n.v.path+" (rewritten)", b.Bytes())
	if err != nil {
		n.t.Fatalf("vectors: %v", err)
	}
	return Node{n.t, v}
}

func (n Node) kid(i int) Node {
	return Node{n.t, n.v.kids[i]}
}

func (n Node) want(k Kind) {
	n.t.Helper()
	if n.v.kind != k {
		n.t.Fatalf("vectors: %s is %v, not %v", n.v.path, n.v.kind, k)
	}
}

// parse reads b, the text of the file called file, as one JSON value.
func parse(file string, b []byte) (*value, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	p := parser{d: d, text: b}
	v, err := p.value(file)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", file, err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, fmt.Errorf("%s: text after the value", file)
	}
	return v, nil
}

// parser walks a file's tokens with encoding/json, which checks the grammar, and cuts each value's text
// out of the file by the decoder's offsets.
type parser struct {
	d    *json.Decoder
	text []byte
}

// start returns the offset of the next token: the decoder's offset is the end of the last token, before
// any whitespace, comma or colon that separates it from the next.
func (p *parser) start() int64 {
	i := p.d.InputOffset()
	for i < int64(len(p.text)) && strings.IndexByte(" \t\r\n,:", p.text[i]) >= 0 {
		i++
	}
	return i
}

func (p *parser) value(path string) (*value, error) {
	from := p.start()
	tok, err := p.d.Token()
	if err != nil {
		return nil, err
	}
	v := &value{path: path}
	switch tok := tok.(type) {
	case json.Delim:
		if tok == '{' {
			v.kind = Object
			if err := p.members(v); err != nil {
				return nil, err
			}
		} else {
			v.kind = Array
			for i := 0; p.d.More(); i++ {
				item, err := p.value(path + "[" + strconv.Itoa(i) + "]")
				if err != nil {
					return nil, err
				}
				v.kids = append(v.kids, item)
			}
		}
		if _, err := p.d.Token(); err != nil { // the closing delimiter
			return nil, err
		}
	case string:
		v.kind = String
	case json.Number:
		v.kind = Number
	case bool:
		v.kind = Bool
	case nil:
		v.kind = Null
	}
	v.raw = p.text[from:p.d.InputOffset()]
	return v, nil
}

func (p *parser) members(v *value) error {
	for p.d.More() {
		from := p.start()
		if _, err := p.d.Token(); err != nil {
			return err
		}
		name := unquote(p.text[from:p.d.InputOffset()])
		if slices.Contains(v.names, name) {
			return fmt.Errorf("%s repeats the member name %q", v.path, name)
		}
		kid, err := p.value(v.path + "." + name)
		if err != nil {
			return err
		}
		v.names = append(v.names, name)
		v.kids = append(v.kids, kid)
	}
	return nil
}

// unquote decodes lit, a JSON string literal whose grammar the decoder has checked. An escaped surrogate
// that is not half of an escaped pair becomes its WTF-8 bytes.
func unquote(lit []byte) string {
	s := lit[1 : len(lit)-1]
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if s[i] != '\\' {
			out = append(out, s[i])
			i++
			continue
		}
		if s[i+1] != 'u' {
			out = append(out, escapes[s[i+1]])
			i += 2
			continue
		}
		r := hex4(s[i+2 : i+6])
		i += 6
		if 0xD800 <= r && r < 0xDC00 && i+6 <= len(s) && s[i] == '\\' && s[i+1] == 'u' {
			if low := hex4(s[i+2 : i+6]); 0xDC00 <= low && low <= 0xDFFF {
				out = utf8.AppendRune(out, utf16.DecodeRune(r, low))
				i += 6
				continue
			}
		}
		if utf16.IsSurrogate(r) {
			out = append(out, 0xE0|byte(r>>12), 0x80|byte(r>>6)&0x3F, 0x80|byte(r)&0x3F)
			continue
		}
		out = utf8.AppendRune(out, r)
	}
	return string(out)
}

// escapes maps the character after a backslash to the one it stands for, \u aside.
var escapes = [256]byte{'"': '"', '\\': '\\', '/': '/', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t'}

func hex4(h []byte) rune {
	r, _ := strconv.ParseUint(string(h), 16, 16) // the decoder checked the four hex digits
	return rune(r)
}

// The fixed DER prefixes of an Ed25519 private key as PKCS#8 and a public key as SPKI, before the 32 bytes.
const (
	pkcs8Prefix = "\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20"
	spkiPrefix  = "\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00"
)

// suite is the suite every key of the vector files' own is in, and the prefix of its key text.
const suite = "ed25519."

// keyFiles are the vector files with a keys section.
var keyFiles = []string{"v5.json", "events.json", "http-v5.json"}

// VectorKey returns the vector key called name as its key texts, private then public, derived by the vector
// files' rule: its seed is SHA-256("paztport-v3-vector-key:" + name), a seed string the files keep from version
// 3's, as their about says, and each text is "ed25519." then the base64url of the key's PKCS#8 or SPKI. It fails
// the test unless some vector file's keys lists name, and every file that lists it gives these two texts as its
// priv and pub. An entry with no priv, such as events.json's payment-mldsa44, is not one of a file's own keys and
// is not a vector key: a test reads its pub from the file.
func VectorKey(t testing.TB, name string) (priv, pub string) {
	t.Helper()
	_, wantPriv, wantPub := derivedKey(name)
	listed := false
	for _, file := range keyFiles {
		keys := Load(t, file).Get("keys")
		if !keys.Has(name) {
			continue
		}
		listed = true
		checkKey(t, file+"'s keys", keys.Get(name), name, wantPriv, wantPub)
	}
	if !listed {
		t.Fatalf("vectors: no vector file lists the key %q", name)
	}
	return wantPriv, wantPub
}

// checkKey fails the test unless key, the entry called name in where, gives the texts the rule derives.
func checkKey(t testing.TB, where string, key Node, name, wantPriv, wantPub string) {
	t.Helper()
	if !key.Has("priv") {
		t.Fatalf("vectors: %s give %q no priv, so it is not one of the file's own keys", where, name)
	}
	if key.Get("priv").Str() != wantPriv || key.Get("pub").Str() != wantPub {
		t.Fatalf("vectors: %s give key %q other than the vector files' rule derives", where, name)
	}
}

// RawSign returns the bare Ed25519 signature of the vector key called name over msg exactly as given, with no
// domain prefix or suite line added. A test signs with it the bytes no SDK signer would sign: a message as an
// earlier wire version signed it, or one that names another suite than the key's own.
func RawSign(t testing.TB, name string, msg []byte) []byte {
	t.Helper()
	RulesKey(t, name) // fails the test unless the rules, or a vector file, list the key
	priv, _, _ := derivedKey(name)
	return ed25519.Sign(priv, msg)
}

// derivedKey returns the vector key called name, derived by the vector files' rule, and the key texts a keys
// section gives as its priv (PKCS#8) and pub (SPKI).
func derivedKey(name string) (priv ed25519.PrivateKey, privText, pubText string) {
	seed := sha256.Sum256([]byte("paztport-v3-vector-key:" + name))
	priv = ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	privText = suite + base64.RawURLEncoding.EncodeToString([]byte(pkcs8Prefix+string(seed[:])))
	pubText = suite + base64.RawURLEncoding.EncodeToString([]byte(spkiPrefix+string(pub)))
	return priv, privText, pubText
}
