// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection.cc, quic_session.cc and quic_packet_creator.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// In QUICHE WriteOrBufferData calls WriteBufferedData synchronously.
// Here the protocol loop owns packet creation. Queue the end offset of
// each call, preserving its scoped flush and its ConsumeData fast path
// across consecutive datagrams. No caller-owned buffers are retained.
type streamWrite struct {
	stream           *Stream
	end              uint64
	fin, flush, fast bool
}

type packetFlusher struct {
	// Only OnCanWrite can stage multiple datagrams. The outer flusher
	// owns the batch across packet boundaries and encryption levels.
	batchWriter   *chromiumPacketWriter
	depth         int
	continuing    bool
	lossFast      bool
	direct        []streamWrite
	beforeControl int         // writes from nested MaybeBundleOpportunistically
	active        streamWrite // a resumed write from the blocked list
}

// ScopedPacketFlusher shares the connection's flush scope across
// control, QPACK and request streams.
func (st *Stream) ScopedPacketFlusher() func() { return st.session.ScopedPacketFlusher() }

// ScopedPacketFlusher groups nonblocking stream writes such as a QPACK
// instruction and HEADERS. Call the returned function once before waiting
// for progress. Nested scopes flush only on leaving the outermost scope.
func (s *Session) ScopedPacketFlusher() func() {
	s.flusher.depth++
	return s.endPacketFlusher
}

func (s *Session) endPacketFlusher() {
	s.flusher.depth--
	if s.flusher.depth == 0 {
		s.flusher.finishBatch()
		s.signal()
	}
}

// Go can accept the next call before the direct WriteBufferedData call
// finishes. Preserve each fragment's end and FIN for the packet loop.
func (f *packetFlusher) push(st *Stream, hadBufferedData bool) {
	write := streamWrite{stream: st, end: st.sendBuffer.streamOffset, fin: st.finBuffered}
	// Write bundled decoder instructions before returning to ConsumeData,
	// ConsumeRetransmittableControlFrame or the ACK alarm.
	if !hadBufferedData && st.isStatic && st.staticType == 3 {
		if st.session.prepareBundledPacket() && st.writeBufferedData(&write) {
			return
		}
	}
	st.directWrite = true
	f.direct = append(f.direct, write)
	if f.depth == 0 {
		f.finishBatch()
		st.session.signal()
	}
}

// A synchronous QPACK write shares the current packet. ConsumeData
// handles both the nested decoder write and any pending ACK.
func (s *Session) prepareBundledPacket() bool {
	if !s.packetCreator.flusherAttached || !s.cryptoStream.encryptionEstablished || s.writer != nil && s.writer.isWriteBlocked() {
		return false
	}
	level := s.framer.getEncryptionLevelToSendApplicationData()
	if p := &s.packetCreator.packet; p.creator != nil {
		return p.encryptionLevel == level && p.err == nil
	}
	f := s.scopedPacketFlusher(nil, time.Now())
	return f.packetAtLevel(level) != nil
}

// If the Go writer is still busy, retain the order of decoder
// instructions and the control frame that triggered their flush.
// A retransmission never bundles new decoder instructions.
func (s *Session) prepareControlPacket(typ transmissionType) bool {
	creator := &s.packetCreator
	if creator.flusherAttached && creator.packet.creator != nil {
		return true
	}
	if typ != notRetransmission && creator.flusherAttached {
		flusher := s.scopedPacketFlusher(nil, time.Now())
		return flusher.applicationPacket() != nil
	}
	if s.application != nil && (creator.flusherAttached || s.flusher.depth != 0) {
		priorWrites := len(s.flusher.direct)
		s.flusher.depth++
		s.maybeBundleOpportunistically()
		s.flusher.depth--
		if s.framer.isProcessingPacket {
			s.takeWriteCompletion()
		}
		if s.err != nil || !s.cryptoStream.encryptionEstablished {
			return false
		}
		if len(s.flusher.direct) > priorWrites {
			s.flusher.beforeControl = len(s.flusher.direct)
		}
		if priorWrites == 0 && s.flusher.active.stream == nil && s.prepareBundledPacket() {
			s.flushDirectWrites()
		}
	}
	if !creator.flusherAttached || creator.packet.creator == nil {
		s.signal()
		return false
	}
	return s.err == nil
}

func (f *packetFlusher) finishBatch() {
	if n := len(f.direct); n > 0 {
		f.direct[n-1].flush = true
	}
}

func (f *packetFlusher) pop() {
	if f.beforeControl > 0 {
		f.beforeControl--
	}
	f.direct[0] = streamWrite{}
	if len(f.direct) > 1 {
		f.direct = f.direct[1:]
	} else {
		f.direct = f.direct[:0]
	}
}

// When ShouldGeneratePacket stops ConsumeData, QuicStream returns to the
// blocked list. OnCanWrite will select priorities again and may combine
// all bytes buffered in the meantime.
func (s *Session) pauseStreamWrites() {
	f := &s.flusher
	f.continuing = false
	f.lossFast = false
	if f.depth != 0 {
		return
	}
	if f.active.stream != nil {
		s.markConnectionLevelWriteBlocked(f.active.stream.id)
		f.active = streamWrite{}
	}
	for len(f.direct) > 0 {
		st := f.direct[0].stream
		st.directWrite = false
		s.markConnectionLevelWriteBlocked(st.id)
		f.pop()
	}
}

// Finish a suspended ConsumeData and the direct writes queued by
// WriteOrBufferData before resuming the blocked stream list.
func (s *Session) resumeStreamWrites() bool {
	f := &s.flusher
	if f.depth != 0 {
		return false
	}
	if f.active.stream != nil && !s.resumeBlockedStream() {
		return false
	}
	return s.flushDirectWrites()
}

// Resume synchronous WriteOrBufferData calls in their original order.
// Only a blocked write enters the priority list.
func (s *Session) flushDirectWrites() bool {
	f, p := &s.flusher, &s.packetCreator.packet
	for len(f.direct) > 0 {
		w := &f.direct[0]
		st := w.stream
		if st.directWrite && !st.writeSideClosed {
			if !st.writeBufferedData(w) {
				return false
			}
			if st.writeSideClosed || (!st.HasBufferedData() && !st.finBuffered) {
				st.directWrite = false
			}
		}
		flush := w.flush && len(p.queuedFrames) != 0 || w.fast
		bundleComplete := f.beforeControl == 1
		f.pop()
		// A handle callback can enqueue another write on this stream.
		// Retire the completed entry before handing back control.
		st.onHandleCanWrite()
		// OnStreamReset can flush this packet from the callback. Leave
		// the next entry queued for a fresh application packet.
		if p.creator == nil || p.err != nil {
			return false
		}
		if bundleComplete {
			// Return to ConsumeRetransmittableControlFrame at this boundary.
			return true
		}
		if flush {
			return false
		}
	}
	return true
}

func (s *Session) resumeBlockedStream() bool {
	w := &s.flusher.active
	st := w.stream
	if !st.onCanWrite() {
		return false
	}
	if !st.writeSideClosed && st.HasBufferedData() && !st.flowController.isBlocked() {
		s.markConnectionLevelWriteBlocked(st.id)
	}
	flush := w.fast
	*w = streamWrite{}
	st.onHandleCanWrite()
	p := &s.packetCreator.packet
	return !flush && p.creator != nil && p.err == nil
}
