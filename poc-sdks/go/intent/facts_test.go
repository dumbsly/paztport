// Copyright 2026 The Paztport Authors
// SPDX-License-Identifier: Apache-2.0

package intent_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/dumbsly/paztport/poc-sdks/go/intent"
)

// TestAnOriginsFactsWriteTheItemAReaderReads writes facts of each kind as one item, its members in canonical
// order whatever order they were given in, and ParseItem reads the item back as the same facts.
func TestAnOriginsFactsWriteTheItemAReaderReads(t *testing.T) {
	f, err := intent.NewFacts(intent.Str("order", "123"), intent.JSON("note", "null"), intent.Int("amount", 100),
		intent.JSON("lines", `{"k":[1,"a"],"z":null}`))
	if err != nil {
		t.Fatal(err)
	}
	item, err := f.Item()
	const want = `{"facts":{"amount":100,"lines":{"k":[1,"a"],"z":null},"note":null,"order":"123"}}`
	if err != nil || item != want {
		t.Fatalf("Item = %q, %v, want %q", item, err, want)
	}
	read, err := intent.ParseItem(item)
	if err != nil {
		t.Fatalf("ParseItem: %v", err)
	}
	if !slices.Equal(read.Names(), f.Names()) {
		t.Fatalf("the item reads as %q, written from %q", read.Names(), f.Names())
	}
	for _, n := range f.Names() {
		wrote, _ := f.JSON(n)
		if got, ok := read.JSON(n); !ok || got != wrote {
			t.Errorf("the fact %q reads as %q, %t, written as %q", n, got, ok, wrote)
		}
	}
}

// TestAStringFactIsEscapedAsJCSEscapesIt writes a string no plain quoting would carry, and the reader gives the
// same string back: the item's text is the writer's, never the application's.
func TestAStringFactIsEscapedAsJCSEscapesIt(t *testing.T) {
	const value = "a \"quoted\" line\nwith Zürich,   and </script>"
	f, err := intent.NewFacts(intent.Str("note", value))
	if err != nil {
		t.Fatal(err)
	}
	item, err := f.Item()
	if err != nil {
		t.Fatal(err)
	}
	read, err := intent.ParseItem(item)
	if err != nil {
		t.Fatalf("ParseItem(%q): %v", item, err)
	}
	if got, ok := read.Str("note"); !ok || got != value {
		t.Fatalf("Str = %q, %t, want %q", got, ok, value)
	}
}

// TestNewFactsRefusesWhatAReaderWouldRefuse refuses a fact whose name is no fact name, a name given twice, and a
// value with no canonical text, and never quotes the value in the refusal.
func TestNewFactsRefusesWhatAReaderWouldRefuse(t *testing.T) {
	const secret = "s3cret-value"
	for name, facts := range map[string][]intent.Fact{
		"the zero fact":             {{}},
		"an empty name":             {intent.Str("", secret)},
		"an upper-case name":        {intent.Str("Amount", secret)},
		"a name of 33 characters":   {intent.Str(strings.Repeat("a", 33), secret)},
		"a name with an underscore": {intent.Str("image_digest", secret)},
		"a name twice":              {intent.Str("order", secret), intent.Int("order", 1)},
		"a string not UTF-8":        {intent.Str("order", secret+"\xff")},
		"a negative integer":        {intent.Int("amount", -1)},
		"an integer past 2^53 - 1":  {intent.Int("amount", 1<<53)},
		"text that is not JSON":     {intent.JSON("note", secret)},
		"text with a space":         {intent.JSON("note", ` "`+secret+`"`)},
		"a number not an integer":   {intent.JSON("amount", "1.5")},
		"members out of order":      {intent.JSON("lines", `{"b":1,"a":"`+secret+`"}`)},
		"no text":                   {intent.JSON("note", "")},
		"a good fact then a bad":    {intent.Int("amount", 1), intent.JSON("note", "")},
	} {
		f, err := intent.NewFacts(facts...)
		if err == nil {
			t.Errorf("%s: NewFacts = %q, want a refusal", name, f.Names())
			continue
		}
		if len(f.Names()) != 0 {
			t.Errorf("%s: a refusal holds the facts %q", name, f.Names())
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("%s: the refusal %q quotes the value", name, err)
		}
	}
}

// TestTheLargestIntegerIsAFact takes 2^53 - 1, the largest protocol integer, and 0.
func TestTheLargestIntegerIsAFact(t *testing.T) {
	f, err := intent.NewFacts(intent.Int("most", 1<<53-1), intent.Int("least", 0))
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := f.Int("most"); !ok || n != 1<<53-1 {
		t.Errorf("Int(most) = %d, %t", n, ok)
	}
	if n, ok := f.Int("least"); !ok || n != 0 {
		t.Errorf("Int(least) = %d, %t", n, ok)
	}
}

// TestNoFactsHaveNoItem gives the zero Facts for no fact, and no item for it: an origin with no facts puts none.
func TestNoFactsHaveNoItem(t *testing.T) {
	none, err := intent.NewFacts()
	if err != nil || len(none.Names()) != 0 {
		t.Fatalf("NewFacts() = %q, %v, want no facts", none.Names(), err)
	}
	for name, f := range map[string]intent.Facts{"NewFacts()": none, "the zero Facts": {}} {
		if item, err := f.Item(); err == nil {
			t.Errorf("%s: Item = %q, want a refusal", name, item)
		}
	}
}

// TestAFactIsReadOnlyAsItsOwnKind reads a string fact with Str and an integer fact with Int, and neither as the
// other, nor a fact that is not there, nor a null: the string "100" is not the integer 100.
func TestAFactIsReadOnlyAsItsOwnKind(t *testing.T) {
	f, err := intent.ParseItem(`{"facts":{"amount":100,"note":null,"order":"100"}}`)
	if err != nil {
		t.Fatal(err)
	}
	if s, ok := f.Str("order"); !ok || s != "100" {
		t.Errorf("Str(order) = %q, %t, want 100", s, ok)
	}
	if n, ok := f.Int("amount"); !ok || n != 100 {
		t.Errorf("Int(amount) = %d, %t, want 100", n, ok)
	}
	for _, name := range []string{"amount", "note", "absent"} {
		if s, ok := f.Str(name); ok || s != "" {
			t.Errorf("Str(%s) = %q, %t, want none", name, s, ok)
		}
	}
	for _, name := range []string{"order", "note", "absent"} {
		if n, ok := f.Int(name); ok || n != 0 {
			t.Errorf("Int(%s) = %d, %t, want none", name, n, ok)
		}
	}
}
