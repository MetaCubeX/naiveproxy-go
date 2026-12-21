// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

func (m *clientMigration) readIfReady(now time.Time, probe *pathValidationContext) (*chromiumPacketReader, datagramRead) {
	count := len(m.packetReaders)
	// Dispatch each socket independently. A later ACK on the default path
	// can advance the receive window past a reply already read here.
	if probe != nil {
		count++
	}
	// StartReading can dispatch a burst synchronously. On a pending read
	// or a yield, give the other sockets' posted callbacks a turn.
	for i := 0; i < count; i++ {
		if m.nextReader >= count {
			m.nextReader = 0
		}
		var reader *chromiumPacketReader
		if m.nextReader == len(m.packetReaders) {
			reader = probe.reader
		} else {
			reader = m.packetReaders[m.nextReader].reader
		}
		data, ready := reader.readIfReady(now)
		if !ready || reader.numPacketsRead == 0 {
			m.nextReader++
		}
		if ready {
			return reader, data
		}
	}
	return nil, datagramRead{}
}

func (p *pathValidationContext) close() {
	p.reader.closeSocket()
	p.writer.onSocketClosed()
	p.reader.join()
}

func (m *clientMigration) close() {
	if m == nil || len(m.packetReaders) == 0 {
		return
	}
	// Close readers in registration order. The session owns the final
	// reader and its active writer, even if no migration took place.
	for _, path := range m.packetReaders[:len(m.packetReaders)-1] {
		path.close()
	}
}

// A peer can reply before net.Conn.Write has returned. Resume only
// this validation, after its challenge buffer is no longer borrowed.
func (d *chromiumPathValidationWriterDelegate) onWriteUnblocked(now time.Time) {
	s, path := d.session, d.path
	if s.err != nil || s.pathValidator.path != path {
		return
	}
	if path.pendingResponse != nil {
		s.sendPathResponse(path.pendingResponse, path.reader, now)
		path.pendingResponse = nil
	}
	if path.validated && s.err == nil {
		s.onPathValidationSuccess(s.pathValidator.releaseContext(), now)
	}
}
