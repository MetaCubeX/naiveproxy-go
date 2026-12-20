// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_client_session.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"context"
	"net"
	"net/netip"
	"reflect"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxReadersPerQuicSession = 5

type pathValidationContext struct {
	reader          *chromiumPacketReader
	writer          *chromiumPacketWriter
	self            netip.AddrPort
	preferred       bool
	validated       bool
	responsePacket  uint64
	wroteChallenge  bool
	pendingResponse []byte
}

func (p *pathValidationContext) challengeWritePending() bool {
	return p.wroteChallenge && p.writer.isWriteBlocked()
}

type clientMigration struct {
	peer                     netip.AddrPort
	redial                   func(context.Context) (net.Conn, error)
	dialReady                chan net.Conn
	cancelDial               context.CancelFunc
	preferred                bool
	validator                pathValidator
	alternative              connectionIDData
	receiving                *chromiumPacketReader
	original                 *pathValidationContext
	paths                    []*pathValidationContext
	sendPacketAfterMigration bool
	nextReader               int
}

// SetPortMigrationDialer is called once before StartReading. The host binds
// redial to the proxy address returned by its own resolver. No address from
// a packet, transport parameter or session ticket can reach that callback.
func (s *Session) SetPortMigrationDialer(endpoint netip.AddrPort, redial func(context.Context) (net.Conn, error)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.pool == nil || !s.sessionKey.ProxyChain.IsDirect() || s.err != nil || s.reader.completed != nil || s.cancel != nil || s.migration != nil ||
		redial == nil || !endpoint.IsValid() || endpoint.Port() == 0 || socketAddress(s.remote) != endpoint ||
		socketAddress(s.local).Port() == 0 {
		return
	}
	s.migration = &clientMigration{peer: endpoint, redial: redial, dialReady: make(chan net.Conn), validator: pathValidator{conn: &s.quicConnection}}
}

func (s *Session) onServerPreferredAddressAvailable(address netip.AddrPort) {
	// Server-directed address or port changes are outside the host's
	// authorization. Only an exact match may probe a new local port.
	if s.migration == nil || address != s.migration.peer {
		return
	}
	s.startProbing(true)
}

func (s *Session) onPathDegrading() {
	if s.migration == nil || !s.isHandshakeConfirmed() || s.connectionMigrationDisabled {
		return
	}
	s.startProbing(false)
}

func (s *Session) startProbing(preferred bool) {
	m := s.migration
	if s.err != nil || m.cancelDial != nil || m.validator.path != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.cancelDial, m.preferred = cancel, preferred
	redial, current, ready := m.redial, s.reader.socket, m.dialReady
	go func() {
		wire, err := redial(ctx)
		// A dialer must return a fresh socket. Never tear down the current
		// session if a host inadvertently returns the same connection.
		if wire != nil && reflect.ValueOf(wire).Comparable() && wire == current {
			wire = nil
		}
		if err != nil && wire != nil {
			wire.Close()
			wire = nil
		}
		select {
		case ready <- wire:
		case <-ctx.Done():
			if wire != nil {
				wire.Close()
			}
		}
	}()
}

func (s *Session) finishStartProbing(wire net.Conn, now time.Time) {
	m := s.migration
	m.cancelDial()
	m.cancelDial = nil
	if wire == nil {
		return
	}
	self := socketAddress(wire.LocalAddr())
	if s.err != nil || socketAddress(wire.RemoteAddr()) != m.peer || !self.IsValid() || self.Port() == 0 ||
		self.Addr() != s.selfAddress.Addr() || self.Port() == s.selfAddress.Port() {
		wire.Close()
		return
	}
	path := &pathValidationContext{self: self, preferred: m.preferred}
	path.writer = newChromiumPacketWriter(wire)
	path.reader = newChromiumPacketReader(wire)
	path.reader.startReadLoop(s.signal)
	s.validatePath(path, now)
}

func (s *Session) onPathValidationSuccess(path *pathValidationContext, now time.Time) {
	m := s.migration
	m.validator.resetPathValidation()
	if path.preferred {
		s.sent.stats.serverPreferredAddressValidated = true
	} else if s.getNumActiveStreams()+s.numDrainingStreams == 0 {
		s.onPathValidationFailureAtClient(path)
		e := newConnectionCloseFrame(qConnectionMigrationNoMigratableStreams, 0, base.ERR_NETWORK_CHANGED.Error(), 0)
		e.cause = base.ERR_NETWORK_CHANGED
		s.fail(e, false)
		return
	}
	s.migrateToSocket(path, now)
}

func (s *Session) migrateToSocket(path *pathValidationContext, now time.Time) {
	m := s.migration
	if len(m.paths)+1 >= maxReadersPerQuicSession || s.err != nil {
		s.onPathValidationFailureAtClient(path)
		return
	}
	// v154 would promote an empty CID when both IDs were retired
	// and only the default path got a replacement. Keep that path.
	if s.peerIssuedCIDManager.limit != 0 && m.alternative.connectionID.isEmpty() {
		s.onPathValidationFailureAtClient(path)
		return
	}
	oldWriter := s.writer
	path.writer.forceWriteBlocked = true
	if err := s.migratePath(path, now); err != nil {
		s.onPathValidationFailureAtClient(path)
		s.fail(err, false)
		return
	}
	if m.original == nil {
		m.original = &pathValidationContext{reader: s.reader, writer: oldWriter}
	}
	m.paths = append(m.paths, path)
	s.reader = path.reader
	s.local = s.reader.socket.LocalAddr()
}

func (s *Session) writeToNewSocket(now time.Time) {
	path := s.migration.paths[len(s.migration.paths)-1]
	if path.writer != s.writer {
		path.pendingResponse = nil
		return
	}
	s.migration.sendPacketAfterMigration = true
	s.writer.forceWriteBlocked = false
	// Only the just-promoted socket may answer the deferred challenge.
	if data := path.pendingResponse; data != nil {
		path.pendingResponse = nil
		if s.err == nil && !s.writer.isWriteBlocked() {
			f := s.scopedPacketFlusher(s.writer.buffer[:], now)
			s.sendPathResponse(data)
			s.fail(f.submit(s.writer), false)
		}
	}
	if !s.writer.isWriteBlocked() && s.err == nil {
		s.onWriteUnblocked(now)
	}
}

func (s *Session) onProbeEvents(now time.Time) {
	m := s.migration
	path := m.validator.path
	if path == nil {
		return
	}
	if path.pendingResponse != nil && !path.writer.isWriteBlocked() {
		s.writePathProbe(path, fPathResponse, path.pendingResponse, now)
		path.pendingResponse = nil
	}
	if path.validated && !path.challengeWritePending() {
		s.onPathValidationSuccess(path, now)
		return
	}
	if expired(path.writer.retryAt, now) {
		path.writer.retryPacketAfterNoBuffers()
	}
	if expired(m.validator.retryTimer, now) {
		m.validator.onRetryTimeout(now)
	}
}

func (m *clientMigration) nextDeadline(deadline time.Time) time.Time {
	if m != nil && m.validator.path != nil {
		deadline = earlier(deadline, m.validator.retryTimer)
		deadline = earlier(deadline, m.validator.path.writer.retryAt)
	}
	return deadline
}

func (m *clientMigration) readIfReady(now time.Time, initial *chromiumPacketReader) (*chromiumPacketReader, datagramRead, bool) {
	count := 1 + len(m.paths)
	probe := m.validator.path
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
		reader := initial
		if m.nextReader > len(m.paths) {
			reader = probe.reader
		} else if m.nextReader != 0 {
			reader = m.paths[m.nextReader-1].reader
		}
		data, ready := reader.readIfReady(now)
		if !ready || reader.numPacketsRead == 0 {
			m.nextReader++
		}
		if ready {
			return reader, data, true
		}
	}
	return nil, datagramRead{}, false
}

func (p *pathValidationContext) close() {
	p.reader.closeSocket()
	p.writer.onSocketClosed()
	p.reader.stopReading()
}

func (m *clientMigration) close() {
	if m == nil {
		return
	}
	if m.validator.path != nil {
		m.validator.path.close()
	}
	if m.original == nil {
		return
	}
	// Close readers in registration order. The session owns the final
	// reader and its active writer, even if no migration took place.
	m.original.close()
	for _, path := range m.paths[:len(m.paths)-1] {
		path.close()
	}
}

// A failed probe write affects only the path being validated.
func (v *pathValidator) onProbeWriteComplete(result datagramWrite) {
	if err := v.path.writer.onWriteComplete(result); err != nil {
		v.cancelPathValidation()
	}
}

// WriteToNewSocket runs after the packet callback, even when a later
// frame in the same packet has already closed the migrated connection.
func (s *Session) finishMigrationEvents(now time.Time) {
	if s.err == nil {
		s.onProbeEvents(now)
	}
	if s.writer.forceWriteBlocked {
		s.writeToNewSocket(now)
	}
}
