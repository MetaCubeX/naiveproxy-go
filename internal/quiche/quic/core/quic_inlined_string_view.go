// Copyright 2025 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_inlined_string_view.h in NaiveProxy v154.0.8037.49-5.

package core

// QuicInlinedStringView<16>. Retain the last byte tag, but keep ViewRep
// in a typed slice so pointer relocation and GC see its backing storage.
type quicInlinedStringView struct {
	inline   [sendBufferMaxInlinedSize + 1]byte
	external []byte
}

const notInlinedMarker = 0xff

func newQuicInlinedStringView(source []byte) quicInlinedStringView {
	var s quicInlinedStringView
	if len(source) == 0 {
		s.clear()
		return s
	}
	if len(source) > sendBufferMaxInlinedSize {
		s.external = source
		s.setLastByte(notInlinedMarker)
		return s
	}
	copy(s.inline[:], source)
	s.setLastByte(byte(len(source)))
	return s
}

func (s *quicInlinedStringView) isInlined() bool {
	return s.lastByte() != notInlinedMarker
}

func (s *quicInlinedStringView) data() []byte {
	if !s.isInlined() {
		return s.external
	}
	if s.lastByte() == 0 {
		return nil
	}
	return s.inline[:]
}

func (s *quicInlinedStringView) size() int {
	if s.isInlined() {
		return int(s.lastByte())
	}
	// The marker never overlaps the separate slice length in Go.
	return len(s.external)
}

func (s *quicInlinedStringView) empty() bool { return s.size() == 0 }

func (s *quicInlinedStringView) view() []byte {
	n := s.size()
	return s.data()[:n:n]
}

func (s *quicInlinedStringView) clear() {
	s.setLastByte(0)
	s.external = nil
}

func (s *quicInlinedStringView) lastByte() byte { return s.inline[sendBufferMaxInlinedSize] }

func (s *quicInlinedStringView) setLastByte(b byte) { s.inline[sendBufferMaxInlinedSize] = b }
