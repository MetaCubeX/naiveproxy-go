// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"
	"net"
	"net/netip"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxReadersPerQuicSession = 5

type pathValidationContext struct {
	reader          *chromiumPacketReader
	writer          *chromiumPacketWriter
	self            netip.AddrPort
	preferred       bool
	validated       bool
	wroteChallenge  bool
	pendingResponse *pathFrameBuffer
}

func (p *pathValidationContext) challengeWritePending() bool {
	return p.wroteChallenge && p.writer.isWriteBlocked()
}

type clientMigration struct {
	peer                      netip.AddrPort
	connectAndConfigureSocket func(context.Context, func(net.Conn, error), netip.AddrPort, net.Conn)

	cancelDial context.CancelFunc
	preferred  bool
	// One entry per registered reader, including the initial socket.
	// The writer stays with its socket until the host has drained it.
	packetReaders            []*pathValidationContext
	sendPacketAfterMigration bool
	nextReader               int
}

// EnablePortMigration pins all probes to the resolved proxy endpoint.
// A packet, transport parameter or ticket cannot nominate a new peer.
func (s *Session) EnablePortMigration(endpoint netip.AddrPort, connect func(context.Context, func(net.Conn, error), netip.AddrPort, net.Conn)) {
	if connect == nil || !s.connected() || s.reader.completed != nil || s.io.active.Load() || s.migration != nil {
		return
	}
	if !endpoint.IsValid() || endpoint.Port() == 0 || SocketAddress(s.remote) != endpoint || SocketAddress(s.local).Port() == 0 {
		return
	}
	s.migration = &clientMigration{peer: endpoint, connectAndConfigureSocket: connect}
}

func (s *Session) onPathValidationSuccess(path *pathValidationContext) {
	if path.preferred {
		s.onServerPreferredAddressProbeSucceeded(path)
	} else {
		s.onPortMigrationProbeSucceeded(path)
	}
}

// The host dialer pins every probe to the same peer. The path object
// distinguishes successive attempts even if the local port is reused.
type chromiumPathValidationWriterDelegate struct {
	session *Session
	path    *pathValidationContext
}

func (d *chromiumPathValidationWriterDelegate) onWriteError(error) {
	d.session.onProbeFailed(d.path)
}

func (s *Session) writeToNewSocket(path *pathValidationContext) {
	// A close or another migration invalidates the posted write.
	if !s.connected() || path.writer != s.writer {
		path.pendingResponse = nil
		return
	}
	// A reverse challenge may have arrived in the packet that promoted
	// this path. The forced block makes Flush queue the response. Only
	// OnCanWrite below can send it, before new stream data or a PING.
	if data := path.pendingResponse; data != nil {
		path.pendingResponse = nil
		f := s.scopedPacketFlusher()
		s.packetCreator.addPaddedSavedFrame(pathResponseFrame{dataBuffer: *data}.quicFrame(), notRetransmission)
		f.flush()
		if !s.connected() {
			return
		}
	}
	s.migration.sendPacketAfterMigration = true
	s.writer.setForceWriteBlocked(false)
}

func (s *Session) onPortMigrationProbeSucceeded(path *pathValidationContext) {
	if !s.hasActiveRequestStreams() {
		s.onPathValidationFailure(path)
		e := newConnectionCloseFrame(qConnectionMigrationNoMigratableStreams, 0, base.ERR_NETWORK_CHANGED.Error(), 0)
		e.cause = base.ERR_NETWORK_CHANGED
		s.closeWithError(e, sendConnectionClosePacket)
		return
	}
	path.writer.delegate = s
	if !s.migrateToSocket(path) {
		s.onPathValidationFailure(path)
	}
}

func (s *Session) onServerPreferredAddressProbeSucceeded(path *pathValidationContext) {
	s.stats.serverPreferredAddressValidated = true
	path.writer.delegate = s
	if !s.migrateToSocket(path) {
		s.onPathValidationFailure(path)
	}
}

func (s *Session) onProbeFailed(path *pathValidationContext) {
	if s.pathValidator.path == path {
		s.pathValidator.cancelPathValidation()
	}
}

func (s *Session) onPathDegrading() {
	if s.migration == nil {
		return
	}
	// No network-change migration or multipath probes on a host net.Conn.
	s.maybeMigrateToDifferentPortOnPathDegrading()
}

func (s *Session) maybeMigrateToDifferentPortOnPathDegrading() {
	if !s.isHandshakeConfirmed() {
		return
	}
	if s.connectionMigrationDisabled {
		return
	}
	s.startProbing(false)
}

func (s *Session) startProbing(preferred bool) {
	m := s.migration
	if !s.connected() || m.cancelDial != nil || s.pathValidator.hasPendingPathValidation() {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelDial, m.preferred = cancel, preferred
	configureCallback := func(wire net.Conn, rv error) {
		if ctx.Err() != nil {
			if wire != nil {
				base.CloseHost(s.taskRunner, wire, nil)
			}
			return
		}
		s.finishStartProbing(wire, rv)
	}
	m.connectAndConfigureSocket(ctx, configureCallback, m.peer, s.reader.socket)
}

func (s *Session) finishStartProbing(wire net.Conn, rv error) {
	m := s.migration
	m.cancelDial()
	m.cancelDial = nil
	if rv != nil || wire == nil {
		return
	}
	self := SocketAddress(wire.LocalAddr())
	if !s.connected() || SocketAddress(wire.RemoteAddr()) != m.peer || !self.IsValid() || self.Port() == 0 ||
		self.Addr() != s.defaultPath.selfAddress.Addr() || self.Port() == s.defaultPath.selfAddress.Port() {
		base.CloseHost(s.taskRunner, wire, nil)
		return
	}
	path := &pathValidationContext{self: self, preferred: m.preferred}
	path.writer = newChromiumPacketWriter(s.taskRunner)
	path.writer.delegate = &chromiumPathValidationWriterDelegate{session: s, path: path}
	go path.writer.writePackets(wire, s.signal)
	path.reader = newChromiumPacketReader(wire, s)
	path.reader.startReading()
	s.validatePath(path)
}

func (s *Session) onPathValidationFailure(path *pathValidationContext) {
	s.onPathValidationFailureAtClient()
	path.writer.delegate = nil
	path.writer.retryTimer.Stop()
	// A failed probe can be inside a read callback. Retire the reader now
	// and perform the blocking socket close and worker joins off sequence.
	if s.io.active.Load() {
		path.reader.stopped = true
		s.taskRunner.RunBlocking(path.close)
	} else {
		path.close()
	}
}

func (s *Session) migrateToSocket(path *pathValidationContext) bool {
	m := s.migration
	if len(m.packetReaders) >= maxReadersPerQuicSession {
		return false
	}
	m.packetReaders = append(m.packetReaders, path)
	path.writer.setForceWriteBlocked(true)
	if !s.migratePath(path) {
		// The failed probe still owns its reader and will close it.
		last := len(m.packetReaders) - 1
		m.packetReaders[last] = nil
		m.packetReaders = m.packetReaders[:last]
		return false
	}
	s.reader = path.reader
	s.setLocalAddr(s.reader.socket.LocalAddr())
	if s.framer.isProcessingPacket {
		// A later frame in this packet can challenge the promoted path.
		s.lastReceivedPacketInfo.validatedPath = path
	}
	if s.io.active.Load() {
		s.taskRunner.PostTask(func() {
			s.writeToNewSocket(path)
		})
	}
	return true
}

func (s *Session) onServerPreferredAddressAvailable(address netip.AddrPort) {
	// Server-directed address or port changes are outside the host's
	// authorization. Only an exact match may probe a new local port.
	if s.migration == nil || address != s.migration.peer {
		return
	}
	s.startProbing(true)
}
