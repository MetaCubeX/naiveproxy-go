// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/http/http_header_block.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package common represents ordered HTTP header blocks and structured fields.
package common

const (
	initialMapBuckets = 11
	cookieKey         = "cookie"
	nullSeparator     = "\x00"
)

func separatorForKey(key string) string {
	if key == cookieKey {
		return "; "
	}
	return nullSeparator
}

type headerValue struct {
	// Fragments is an InlinedVector<string_view, 1>. Only repeated
	// fields need a separate slice.
	inline        [1]string
	multiple      []string
	consolidated  string
	key           string
	size          int
	separatorSize int
}

func newHeaderValue(key, initialValue string) headerValue {
	return headerValue{
		key:           key,
		inline:        [1]string{initialValue},
		size:          len(initialValue),
		separatorSize: len(separatorForKey(key)),
	}
}

func (h *headerValue) fragments() []string {
	if h.multiple != nil {
		return h.multiple
	}
	return h.inline[:]
}

func (h *headerValue) consolidatedValue() string {
	fragments := h.fragments()
	if len(fragments) == 0 {
		return ""
	}
	if len(fragments) == 1 && h.consolidated == "" {
		h.consolidated = fragments[0]
	}
	if len(fragments) > 1 && h.consolidated == "" {
		h.consolidated = writeFragments(fragments, separatorForKey(h.key))
	}
	return h.consolidated
}

func (h *headerValue) append(fragment string) {
	h.size += len(fragment) + h.separatorSize
	h.multiple = append(h.fragments(), fragment)
	h.consolidated = ""
}

func (h *headerValue) Value() string { return h.asPair().Value }

func (h *headerValue) asPair() Header {
	return Header{Name: h.key, Value: h.consolidatedValue()}
}

// HeaderBlockIterator dereferences one ordered entry at a time. Repeated
// values are joined on first access, as in HttpHeaderBlock::iterator.
type HeaderBlockIterator struct {
	entry *linkedHashMapEntry[string, headerValue]
}

func (it HeaderBlockIterator) Header() Header { return it.entry.value.asPair() }
func (it *HeaderBlockIterator) Next()         { it.entry = it.entry.Next() }

// HttpHeaderBlock uses folded keys for lookup and keeps the original
// spelling in HeaderValue. Iterators remain valid across insertions.
type HttpHeaderBlock struct {
	headers            QuicheLinkedHashMap[string, headerValue]
	keySize, valueSize int
}

// Clone iterates consolidated pairs. Like QUICHE, it calls AppendHeader
// directly, so only the key storage contributes to the new byte counter.
func (b *HttpHeaderBlock) Clone() *HttpHeaderBlock {
	clone := new(HttpHeaderBlock)
	for it := b.Begin(); it != b.End(); it.Next() {
		p := it.Header()
		clone.appendHeader(p.Name, p.Value)
	}
	return clone
}

func (b *HttpHeaderBlock) Begin() HeaderBlockIterator { return HeaderBlockIterator{b.headers.Begin()} }
func (b *HttpHeaderBlock) End() HeaderBlockIterator   { return HeaderBlockIterator{} }
func (b *HttpHeaderBlock) Len() int                   { return b.headers.Size() }
func (b *HttpHeaderBlock) TotalBytesUsed() int        { return b.keySize + b.valueSize }

// Find returns nil for end(). Looking up a key does not join its fragments.
func (b *HttpHeaderBlock) Find(key string) *headerValue {
	var hash StringPieceCaseHash
	it := b.headers.Find(string(hash.Key(key)))
	if it == nil {
		return nil
	}
	return &it.value
}

func (b *HttpHeaderBlock) Contains(key string) bool { return b.Find(key) != nil }

func (b *HttpHeaderBlock) Clear() {
	b.keySize = 0
	b.valueSize = 0
	b.headers.Clear()
}

// Insert returns true for a new key, false for a replacement.
func (b *HttpHeaderBlock) Insert(key, value string) bool {
	b.valueSize += len(value)
	iter := b.Find(key)
	if iter == nil {
		b.appendHeader(key, value)
		return true
	}
	b.valueSize -= iter.size
	*iter = newHeaderValue(iter.key, value)
	return false
}

func (b *HttpHeaderBlock) ForEach(fn func(name, value string)) {
	for it := b.headers.Begin(); it != nil; it = it.Next() {
		headerValue := &it.value
		for _, value := range headerValue.fragments() {
			fn(headerValue.key, value)
		}
	}
}

func (b *HttpHeaderBlock) AppendValueOrAddHeader(key, value string) {
	b.valueSize += len(value)
	iter := b.Find(key)
	if iter == nil {
		b.appendHeader(key, value)
		return
	}
	b.valueSize += len(separatorForKey(key))
	iter.append(value)
}

func (b *HttpHeaderBlock) appendHeader(key, value string) {
	backedKey := b.writeKey(key)
	if b.headers.Empty() {
		b.headers = newQuicheLinkedHashMap[string, headerValue](initialMapBuckets)
	}
	var hash StringPieceCaseHash
	b.headers.Insert(string(hash.Key(backedKey)), newHeaderValue(backedKey, value))
}

func (b *HttpHeaderBlock) writeKey(key string) string {
	b.keySize += len(key)
	// Immutable Go strings already retain their backing storage.
	return key
}
