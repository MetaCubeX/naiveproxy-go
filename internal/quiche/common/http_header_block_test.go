package common

import (
	"reflect"
	"strings"
	"testing"
)

func TestHeaderValueFragments(t *testing.T) {
	var block HttpHeaderBlock
	block.Insert("cookie", "a")
	block.AppendValueOrAddHeader("x", "1")
	block.AppendValueOrAddHeader("cookie", "b")
	if it := block.Find("COOKIE"); it == nil || it.Value() != "a; b" {
		t.Fatalf("consolidated cookie %+v", it)
	}
	block.AppendValueOrAddHeader("cookie", "")
	block.AppendValueOrAddHeader("X", "2")
	want := Headers{{"cookie", "a; b; "}, {"x", "1\x002"}}
	for i := 0; i < 2; i++ {
		var got Headers
		for it := block.Begin(); it != block.End(); it.Next() {
			got = append(got, it.Header())
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("consolidated headers %q, want %q", got, want)
		}
	}
	if got := block.Lines(); !reflect.DeepEqual(got, Headers{{"cookie", "a"}, {"cookie", "b"}, {"cookie", ""}, {"x", "1"}, {"x", "2"}}) {
		t.Fatalf("field lines %q", got)
	}
	if block.Insert("COOKIE", "new") || block.TotalBytesUsed() != len("cookienewx1\x002") {
		t.Fatalf("replacement size %d", block.TotalBytesUsed())
	}
	if it := block.Find("cookie"); it == nil || it.Value() != "new" {
		t.Fatalf("stale cookie after replacement %+v", it)
	}
	block.Clear()
	if block.Len() != 0 || block.TotalBytesUsed() != 0 || block.Contains("cookie") {
		t.Fatal("block retains cleared headers")
	}
}

func TestHeaderNameCaseFolding(t *testing.T) {
	for _, n := range []int{headerNameInlineStorage - 1, headerNameInlineStorage, headerNameInlineStorage + 1} {
		var b HttpHeaderBlock
		suffix := strings.Repeat("x", n-3)
		key := "AZ\xC0" + suffix
		b.Insert(key, "1")
		it := b.Find("az\xC0" + suffix)
		if it == nil || it.Value() != "1" || it.asPair().Name != key || b.Find("az\xE0"+suffix) != nil {
			t.Fatalf("case folding changed the stored key or a non-ASCII byte at size %d", n)
		}
	}
}

func TestCloneConsolidatesAndOwnsHeaderEntries(t *testing.T) {
	var block HttpHeaderBlock
	for _, pair := range (Headers{{"cookie", "a"}, {"cookie", "b"}, {"x", "1"}, {"x", "2"}}) {
		block.AppendValueOrAddHeader(pair.Name, pair.Value)
	}
	clone := block.Clone()
	block.Clear()
	want := Headers{{"cookie", "a; b"}, {"x", "1\x002"}}
	if got := clone.Lines(); !reflect.DeepEqual(got, want) {
		t.Fatalf("cloned lines %q, want %q", got, want)
	}
	if clone.TotalBytesUsed() != len("cookiex") {
		t.Fatalf("cloned byte count %d", clone.TotalBytesUsed())
	}
}

func TestHeaderIteratorConsolidatesOnDereference(t *testing.T) {
	var b HttpHeaderBlock
	b.Insert("x", "a")
	b.Insert("cookie", "a")
	b.AppendValueOrAddHeader("cookie", "b")
	it := b.Begin()
	if it == b.End() || it.Header().Name != "x" {
		t.Fatal("first field")
	}
	it.Next()
	entry := b.Find("cookie")
	if b.Find("missing") != nil || entry == nil {
		t.Fatal("wrong entry returned by Find")
	}
	if entry.consolidated != "" {
		t.Fatal("iteration joined unread values")
	}
	if got := it.Header(); got.Name != "cookie" || got.Value != "a; b" {
		t.Fatalf("cookie field %+v", got)
	}
	if entry.consolidated != "a; b" {
		t.Fatal("iterator did not cache the value returned by Find")
	}
	it.Next()
	if it != b.End() {
		t.Fatal("expected end of block")
	}
}

func TestHeaderIteratorAcrossInsertions(t *testing.T) {
	var b HttpHeaderBlock
	b.Insert("X", "first")
	it, field := b.Begin(), b.Find("x")
	for c := 'a'; c <= 't'; c++ {
		b.Insert(string(c), "other")
	}
	b.Insert("x", "updated")
	if it.Header() != (Header{"X", "updated"}) || field.Value() != "updated" {
		t.Fatal("insertion invalidated an existing header")
	}
	it.Next()
	if it.Header().Name != "a" {
		t.Fatal("insertion changed header order")
	}
}

func (b *HttpHeaderBlock) Lines() Headers {
	out := make(Headers, 0, b.Len())
	b.ForEach(func(key, value string) { out = append(out, Header{key, value}) })
	return out
}
