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
	fragments     []string
	consolidated  string
	key           string
	size          int
	separatorSize int
}

func newHeaderValue(key, initialValue string) headerValue {
	return headerValue{
		key:           key,
		fragments:     []string{initialValue},
		size:          len(initialValue),
		separatorSize: len(separatorForKey(key)),
	}
}

func (h *headerValue) consolidatedValue() string {
	if len(h.fragments) == 0 {
		return ""
	}
	if len(h.fragments) == 1 && h.consolidated == "" {
		h.consolidated = h.fragments[0]
	}
	if len(h.fragments) > 1 && h.consolidated == "" {
		h.consolidated = writeFragments(h.fragments, separatorForKey(h.key))
	}
	return h.consolidated
}

func (h *headerValue) append(fragment string) {
	h.size += len(fragment) + h.separatorSize
	h.fragments = append(h.fragments, fragment)
	h.consolidated = ""
}

func (h *headerValue) Value() string { return h.asPair().Value }

func (h *headerValue) asPair() Header {
	return Header{Name: h.key, Value: h.consolidatedValue()}
}

// HeaderBlockIterator dereferences one ordered entry at a time. Repeated
// values are joined on first access, as in HttpHeaderBlock::iterator.
type HeaderBlockIterator struct {
	block *HttpHeaderBlock
	it    int
}

func (it HeaderBlockIterator) Header() Header { return it.block.entries[it.it].asPair() }
func (it *HeaderBlockIterator) Next()         { it.it++ }

// HttpHeaderBlock stores the ordered entries and case-insensitive index of
// QUICHE's linked hash map. Reading consolidated values can populate the
// cache. The session owns the block until it publishes the field lines.
type HttpHeaderBlock struct {
	entries            []headerValue
	index              map[string]int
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

func (b *HttpHeaderBlock) Begin() HeaderBlockIterator { return HeaderBlockIterator{block: b} }
func (b *HttpHeaderBlock) End() HeaderBlockIterator {
	return HeaderBlockIterator{block: b, it: len(b.entries)}
}

func (b *HttpHeaderBlock) Len() int            { return len(b.entries) }
func (b *HttpHeaderBlock) TotalBytesUsed() int { return b.keySize + b.valueSize }

// Find returns nil for end(). Use the entry before modifying the block.
// Finding an entry does not join its fragments.
func (b *HttpHeaderBlock) Find(key string) *headerValue {
	var hash StringPieceCaseHash
	i, ok := b.index[string(hash.Key(key))]
	if !ok {
		return nil
	}
	return &b.entries[i]
}

func (b *HttpHeaderBlock) Contains(key string) bool { return b.Find(key) != nil }

func (b *HttpHeaderBlock) Clear() {
	b.keySize = 0
	b.valueSize = 0
	b.entries = nil
	b.index = nil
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
	for i := range b.entries {
		headerValue := &b.entries[i]
		for _, value := range headerValue.fragments {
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
	if b.index == nil {
		b.index = make(map[string]int, initialMapBuckets)
	}
	var hash StringPieceCaseHash
	b.index[string(hash.Key(backedKey))] = len(b.entries)
	b.entries = append(b.entries, newHeaderValue(backedKey, value))
}

func (b *HttpHeaderBlock) writeKey(key string) string {
	b.keySize += len(key)
	// Immutable Go strings already retain their backing storage.
	return key
}
