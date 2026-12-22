// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package core

func (m *clientMigration) readIfReady(probe *pathValidationContext) (*chromiumPacketReader, datagramRead) {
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
		m.nextReader++
		if data, ready := reader.readIfReady(); ready {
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

// net.Conn.Write can still own a PATH_CHALLENGE when the reply arrives.
// A PATH_RESPONSE in the same datagram can also promote the receiving
// socket before WriteToNewSocket releases the forced block. Retain only
// the first reverse challenge, never a second probe or a retry.
func (p *pathValidationContext) deferPathResponse(data pathFrameBuffer) {
	w := p.writer
	if p.pendingResponse != nil || w.retryTimer.IsRunning() {
		return
	}
	if w.forceWriteBlocked && w.packet == nil || p.wroteChallenge && w.packet != nil {
		p.pendingResponse = &data
	}
}

// A peer can reply before net.Conn.Write has returned. Resume only
// this validation, after its challenge buffer is no longer borrowed.
func (d *chromiumPathValidationWriterDelegate) onWriteUnblocked() {
	s, path := d.session, d.path
	if !s.connected() || s.pathValidator.path != path {
		return
	}
	if data := path.pendingResponse; data != nil {
		path.pendingResponse = nil
		s.sendPathResponse(*data, path.reader)
	}
	if path.validated && s.connected() {
		s.onPathValidationSuccess(s.pathValidator.releaseContext())
	}
}
