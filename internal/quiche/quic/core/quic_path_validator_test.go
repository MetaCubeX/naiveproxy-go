package core

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

func dialMigrationSession(t *testing.T, p *interopServer, redial func(context.Context, string) (net.Conn, error)) *Session {
	t.Helper()
	return dialWrappedMigrationSession(t, p, nil, redial)
}

func dialWrappedMigrationSession(t *testing.T, p *interopServer, wrap func(net.Conn) net.Conn, redial func(context.Context, string) (net.Conn, error)) *Session {
	t.Helper()
	target := "127.0.0.1:" + strconv.Itoa(p.port)
	udp, err := net.Dial("udp", target)
	if err != nil {
		t.Fatal(err)
	}
	if wrap != nil {
		udp = wrap(udp)
	}
	s, err := p.pool.newTestTransport(udp, p.key, true, p.c)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	s.pool.Dial = func(ctx context.Context, network string, endpoint netip.AddrPort) (net.Conn, error) {
		if network != "udp" || endpoint.String() != target {
			return nil, net.ErrClosed
		}
		return redial(ctx, endpoint.String())
	}
	s.EnablePortMigration(socketAddress(udp.RemoteAddr()))
	if s.migration == nil {
		t.Fatal("missing port migration")
	}
	s.StartReading()
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := <-s.startCryptoConnect(ctx); err != nil {
		t.Fatal(err)
	}
	return s
}

func triggerPathDegrading(s *Session) {
	s.onTestSequence(func() {
		s.onPathDegradingDetected()
		s.signal()
	})
}

func awaitProbe(t *testing.T, s *Session, attempts uint32) {
	t.Helper()
	end := time.Now().Add(4 * time.Second)
	for time.Now().Before(end) {
		var err error
		var done bool
		s.onTestSequence(func() {
			err = s.err
			done = err == nil && s.stats.numClientProbingAttempts >= attempts &&
				s.pathValidator.path == nil && s.migration.cancelDial == nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if done {
			return
		}
		time.Sleep(time.Millisecond)
	}
	s.onTestSequence(func() {
		t.Errorf("probe did not finish: err=%v attempts=%d responses=%d addresses=%v/%v available IDs=%d", s.err, s.stats.numClientProbingAttempts, s.stats.numPathResponseReceived, s.local, s.defaultPath.selfAddress, len(s.peerIssuedCIDManager.unusedConnectionIDData))
	})
	t.FailNow()
}

func TestQUICInteropPortMigration(t *testing.T) {
	p := migrationPeer(t)
	for _, mode := range []string{"success", "ENOBUFS", "retry", "timeout", "write-error"} {
		t.Run(mode, func(t *testing.T) {
			var writes, dials atomic.Int32
			s := dialMigrationSession(t, p, func(ctx context.Context, endpoint string) (net.Conn, error) {
				dials.Add(1)
				udp, err := (&net.Dialer{}).DialContext(ctx, "udp", endpoint)
				if err != nil {
					return nil, err
				}
				return writeHookConn{Conn: udp, write: func(b []byte) (int, error) {
					n := writes.Add(1)
					switch {
					case mode == "ENOBUFS" && n == 1:
						return 0, noBufferError()
					case mode == "retry" && n == 1, mode == "timeout":
						return len(b), nil
					case mode == "write-error":
						return 0, net.ErrClosed
					}
					return udp.Write(b)
				}}, nil
			})
			expectSourcePort(t, s, nil, socketAddress(s.LocalAddr()).Port())
			st, err := s.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			var before, after netip.AddrPort
			var priorCID, newCID connectionID
			var responses uint32
			s.onTestSequence(func() { before, priorCID = s.defaultPath.selfAddress, s.packetCreator.serverConnectionID })
			triggerPathDegrading(s)
			awaitProbe(t, s, 1)
			s.onTestSequence(func() {
				after, newCID = s.defaultPath.selfAddress, s.packetCreator.serverConnectionID
				responses = s.stats.numPathResponseReceived
			})
			wantMigration := mode != "timeout" && mode != "write-error"
			if before.Addr() != after.Addr() || (before.Port() != after.Port()) != wantMigration || (newCID != priorCID) != wantMigration || (responses != 0) != wantMigration || dials.Load() != 1 {
				t.Fatalf("unexpected migration: %s to %s CID changed=%v responses=%d dials=%d writes=%d", before, after, newCID != priorCID, responses, dials.Load(), writes.Load())
			}
			if mode == "timeout" && writes.Load() != 3 {
				t.Fatalf("timeout writes=%d, want 3", writes.Load())
			}
			if socketAddress(st.session.LocalAddr()) != after || socketAddress(s.LocalAddr()) != after {
				t.Fatal("stream or session reported stale local endpoint")
			}
			expectSourcePort(t, s, st, after.Port())
			expectSourcePort(t, s, nil, after.Port())
			t.Logf("local %s -> %s CID changed=%v responses=%d dials=%d writes=%d", before, after, newCID != priorCID, responses, dials.Load(), writes.Load())
		})
	}
}

func TestQUICInteropPortMigrationCancelsDial(t *testing.T) {
	p := echoServer(t)
	started, stopped := make(chan struct{}), make(chan struct{})
	s := dialMigrationSession(t, p, func(ctx context.Context, _ string) (net.Conn, error) {
		close(started)
		<-ctx.Done()
		close(stopped)
		return nil, ctx.Err()
	})
	p.echo(t, s, []byte("before cancellation"))
	triggerPathDegrading(s)
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("missing probe dial")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-stopped:
	case <-time.After(time.Second):
		t.Fatal("probe dial survived close")
	}
}

func TestPathMigrationHostBoundary(t *testing.T) {
	s := activeTestSession(t)
	target := netip.MustParseAddrPort("127.0.0.1:3128")
	s.pool, s.sessionKey = newTestSessionPool(), testProxyKey(3128)
	s.local = net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:32100"))
	s.remote = net.UDPAddrFromAddrPort(target)
	s.pool.Dial = func(context.Context, string, netip.AddrPort) (net.Conn, error) {
		t.Error("attempted unauthorized probe")
		return nil, net.ErrClosed
	}
	s.EnablePortMigration(netip.MustParseAddrPort("127.0.0.1:3129"))
	if s.migration != nil {
		t.Fatal("installed dialer for different host-provided endpoint")
	}
	s.EnablePortMigration(target)
	if s.migration == nil {
		t.Fatal("missing dialer for exact proxy endpoint")
	}
	s.onServerPreferredAddressAvailable(netip.MustParseAddrPort("127.0.0.1:3129"))
	s.onServerPreferredAddressAvailable(netip.MustParseAddrPort("127.0.0.2:3128"))
	s.onServerPreferredAddressAvailable(netip.MustParseAddrPort("[::1]:3128"))
	s.cryptoStream.state = handshakeComplete
	s.onPathDegrading()
	s.cryptoStream.state = handshakeConfirmed
	s.connectionMigrationDisabled = true
	s.onPathDegrading()
	if s.migration.cancelDial != nil {
		s.migration.cancelDial()
		t.Fatal("started prohibited path validation")
	}
}

type probeConn struct {
	net.Conn
	local, remote netip.AddrPort
	closed        bool
	writes        atomic.Int32
}

func (c *probeConn) LocalAddr() net.Addr         { return net.UDPAddrFromAddrPort(c.local) }
func (c *probeConn) RemoteAddr() net.Addr        { return net.UDPAddrFromAddrPort(c.remote) }
func (c *probeConn) Write(b []byte) (int, error) { c.writes.Add(1); return len(b), nil }
func (c *probeConn) Close() error                { c.closed = true; return c.Conn.Close() }

func probeSocket(t *testing.T, local, remote netip.AddrPort) *probeConn {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() { a.Close(); b.Close() })
	return &probeConn{Conn: a, local: local, remote: remote}
}

func pathTestSession(t *testing.T, spare bool) (*Session, *probeConn) {
	t.Helper()
	s := activeTestSession(t)
	s.pool, s.sessionKey = newTestSessionPool(), testProxyKey(3128)
	s.defaultPath.selfAddress = netip.MustParseAddrPort("127.0.0.1:31200")
	peer := netip.MustParseAddrPort("127.0.0.1:3128")
	s.local = net.UDPAddrFromAddrPort(s.defaultPath.selfAddress)
	s.remote = net.UDPAddrFromAddrPort(peer)
	s.pool.Dial = func(context.Context, string, netip.AddrPort) (net.Conn, error) { return nil, net.ErrClosed }
	s.EnablePortMigration(peer)
	s.replaceInitialServerConnectionID("old")
	s.defaultPath.statelessResetToken = make([]byte, 16)
	if spare {
		if code, _, duplicate := s.peerIssuedCIDManager.onNewConnectionIDFrame(newConnectionIDFrame{sequenceNumber: 1, connectionID: "new", statelessResetToken: [16]byte{1}}); code != qNoError || duplicate {
			t.Fatal(code, duplicate)
		}
	}
	c := probeSocket(t, netip.MustParseAddrPort("127.0.0.1:31201"), peer)
	m := s.migration
	m.cancelDial = func() {}
	m.packetReaders = []*pathValidationContext{{reader: s.reader, writer: s.writer}}
	t.Cleanup(func() {
		s.pathValidator.cancelPathValidation()
		for _, path := range m.packetReaders[1:] {
			path.close()
		}
	})
	return s, c
}

func finishProbeWrite(t *testing.T, path *pathValidationContext) {
	t.Helper()
	select {
	case d := <-path.writer.completed:
		if err := path.writer.onWriteComplete(d); err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("missing probe")
	}
}

func TestProbeInterleavedWithPendingControlPacket(t *testing.T) {
	for _, alternate := range []connectionID{"new", "longer"} {
		for _, stopFirst := range []bool{false, true} {
			s, _, st := decoderWriteSession(t)
			s.defaultPath.serverConnectionID = "old"
			s.packetCreator.setServerConnectionID("old")
			path := &pathValidationContext{reader: &chromiumPacketReader{}, writer: &chromiumPacketWriter{pending: make(chan []byte, 1)}}
			s.migration = &clientMigration{}
			s.pathValidator = pathValidator{conn: &s.quicConnection, path: path}
			s.alternativePath = pathState{selfAddress: path.self, serverConnectionID: alternate}
			stop := quicFrame{typ: frameStopSending, id: st.id, value: 0x10c}
			challenge := quicFrame{typ: framePathChallenge, data: []byte("12345678")}
			recv := []quicFrame{challenge, stop}
			if stopFirst {
				recv[0], recv[1] = stop, challenge
			}
			if err := s.receiveTestFramesOn(t, path.reader, 1, recv...); err != nil || len(s.writer.pending) != 1 || len(path.writer.pending) != 1 {
				t.Fatal("missing control or probe packet", err)
			}
			s.framer.expectedClientConnectionIDLength = uint8(len("old"))
			control, frames := readApplicationFrames(t, s, <-s.writer.pending)
			s.framer.expectedClientConnectionIDLength = uint8(len(alternate))
			probe, response := readApplicationFrames(t, s, <-path.writer.pending)
			want := uint64(2)
			if stopFirst && len(alternate) != len("old") {
				want = 1
			}
			if control.packetNumber != want || probe.packetNumber != 3-want || s.sentPacketManager.unackedPackets.largestSentPacket != 2 || s.packetCreator.packet.packetNumber != 2 {
				t.Fatalf("alternate %q stop first %t: control %d, probe %d, largest %d", alternate, stopFirst, control.packetNumber, probe.packetNumber, s.sentPacketManager.unackedPackets.largestSentPacket)
			}
			if control.destinationConnectionID != "old" || probe.destinationConnectionID != alternate || s.packetCreator.serverConnectionID != "old" {
				t.Fatal("path CID not restored")
			}
			if len(frames) == 0 || frames[0].typ != frameAck || len(response) == 0 || response[0].typ != framePathResponse || string(response[0].data) != "12345678" {
				t.Fatal("wrong path for ACK or PATH_RESPONSE", frames, response)
			}
		}
	}
}

func TestProbeFlushBeforeCheckingWriter(t *testing.T) {
	for _, alternate := range []connectionID{"new", "longer", ""} {
		s := activeTestSession(t)
		s.defaultPath.serverConnectionID = "old"
		s.packetCreator.setServerConnectionID("old")
		path := &pathValidationContext{reader: &chromiumPacketReader{}, writer: &chromiumPacketWriter{packet: []byte("pending")}, wroteChallenge: true}
		s.migration = &clientMigration{}
		s.pathValidator = pathValidator{conn: &s.quicConnection, path: path}
		s.alternativePath = pathState{selfAddress: path.self, serverConnectionID: alternate}
		s.lastReceivedPacketInfo.reader = path.reader
		if alternate.isEmpty() {
			s.pathValidator.path = nil // A prior socket that is no longer under validation.
		}
		f := s.scopedPacketFlusher(make([]byte, s.maxPacketLength()), s.stats.start)
		if s.packetCreator.packet.encryptionLevel != application {
			t.Fatal("missing application packet")
		}
		ack := &ackFrame{largestAcked: 23, packets: packetNumberQueue{{23, 24}}}
		if !s.packetCreator.flushAckFrame(quicFrame{typ: frameAck, ack: ack}) || !s.sendPathResponse([]byte("12345678"), s.lastReceivedPacketInfo.reader, s.stats.start) {
			t.Fatal("queued ACK or blocked path response rejected")
		}
		if s.packetCreator.hasPendingFrames() != (len(alternate) == len("old")) || s.packetCreator.serverConnectionID != "old" {
			t.Fatal("connection ID length change must flush before checking the alternate socket")
		}
		if (path.pendingResponse != nil) != !alternate.isEmpty() || string(path.writer.packet) != "pending" {
			t.Fatal("deferred response lost or sent to a retired path")
		}
		if wire := f.flush(); s.err != nil || len(wire) == 0 || s.packetCreator.packet.packetNumber != 1 {
			t.Fatal("expected only one default-path ACK", s.err)
		}
	}
}

func (v *pathValidator) fireRetryTimer() {
	now := v.retryTimer.deadline
	v.retryTimer.cancel()
	v.onRetryTimeout(now)
}

func TestPathValidationResponses(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.finishStartProbing(c, nil, s.stats.start)
	v := &s.pathValidator
	path := v.path
	if path == nil || s.alternativePath.serverConnectionID != "new" || s.packetCreator.serverConnectionID != "old" || v.retryTimer.deadline != s.stats.start.Add(300*time.Millisecond) {
		t.Fatal("probe did not reserve a separate CID and deadline")
	}
	first := v.probingData[0]
	finishProbeWrite(t, path)
	bad := first
	bad[0] ^= 1
	v.onPathResponse(bad[:], path.reader)
	v.onPathResponse(first[:], s.reader)
	if path.validated || !v.retryTimer.isSet() {
		t.Fatal("wrong reader or mismatched nonce accepted")
	}
	for i := 1; i <= 2; i++ {
		now := v.retryTimer.deadline
		v.fireRetryTimer()
		if v.retryCount != i || v.retryTimer.deadline != now.Add(300*time.Millisecond) {
			t.Fatal("retry schedule", v.retryCount, v.retryTimer)
		}
		finishProbeWrite(t, path)
	}
	if c.writes.Load() != 3 || v.probingData[0] != first {
		t.Fatal("retry count or original nonce lost")
	}
	v.onPathResponse(first[:], path.reader)
	if !path.validated || v.retryTimer.isSet() || s.packetCreator.serverConnectionID != "old" {
		t.Fatal("late response did not validate original challenge")
	}

	if e, ok := s.err.(*ConnectionError); !ok || e.internal != qConnectionMigrationNoMigratableStreams || s.packetCreator.serverConnectionID != "old" || !c.closed {
		t.Fatal("idle migration must close the session, never promote the probe", s.err)
	}
}

func TestConnectionCloseCancelsPathValidation(t *testing.T) {
	s, wire := pathTestSession(t, true)
	s.finishStartProbing(wire, nil, s.stats.start)
	v := &s.pathValidator
	if !v.hasPendingPathValidation() || !v.retryTimer.isSet() {
		t.Fatal("probe did not start")
	}
	finishProbeWrite(t, v.path)
	s.closeConnection(qNoError, "closing", silentClose)
	s.finishClose(nil, s.stats.start)
	if v.hasPendingPathValidation() || v.retryTimer.isSet() || !wire.closed {
		t.Fatal("connection teardown left the path validator running")
	}
	if s.peerIssuedCIDManager.retireConnectionIDAlarm.isSet() {
		t.Fatal("canceling validation rearmed the retirement alarm")
	}
}

func TestPathValidationCurrentRound(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.createStream(0)
	m := s.migration
	v := &s.pathValidator
	// The second socket reuses the same local port. A real all-zero
	// challenge is valid once it has appeared in the current round.
	zero := make([]byte, 8)
	nonces := bytes.NewBufferString("previousoldretry")
	nonces.Write(zero)
	nonces.WriteString("newretry")
	s.packetCreator.random.secure = nonces
	s.finishStartProbing(c, nil, s.stats.start)
	first := v.path
	finishProbeWrite(t, first)
	v.fireRetryTimer()
	finishProbeWrite(t, first)
	v.cancelPathValidation()
	if !c.closed || v.path != nil {
		t.Fatal("old validation survived cancellation")
	}
	if code, _, dup := s.peerIssuedCIDManager.onNewConnectionIDFrame(newConnectionIDFrame{
		sequenceNumber: 2, connectionID: "two", statelessResetToken: [16]byte{2},
	}); dup || code != qNoError {
		t.Fatal("replacement CID", dup, code)
	}
	m.cancelDial = func() {}
	secondSocket := probeSocket(t, c.local, c.remote)
	s.finishStartProbing(secondSocket, nil, s.stats.start)
	second := v.path
	if second == nil || second.reader == first.reader || v.probingData[0] != [8]byte{} {
		t.Fatal("missing fresh validation")
	}
	v.onPathResponse(zero, first.reader)
	v.onPathResponse([]byte("previous"), second.reader)
	v.onPathResponse([]byte("oldretry"), second.reader)
	if second.validated {
		t.Fatal("old challenge or old reader validated the next path")
	}
	finishProbeWrite(t, second)
	v.fireRetryTimer()
	finishProbeWrite(t, second)
	v.onPathResponse([]byte("oldretry"), second.reader)
	if second.validated || secondSocket.writes.Load() != 2 || string(v.probingData[1][:]) != "newretry" {
		t.Fatal("wrong set of outstanding probes")
	}
	v.onPathResponse(zero, second.reader)
	if !second.validated || v.path != nil || s.reader != second.reader || s.packetCreator.serverConnectionID != "two" {
		t.Fatal("late response to the first submitted challenge failed")
	}
}

func TestPathMigrationTransfersPathState(t *testing.T) {
	for _, tc := range []struct {
		name   string
		withID bool
	}{{"with-cid", true}, {"zero-length-cid", false}} {
		t.Run(tc.name, func(t *testing.T) {
			s, c := pathTestSession(t, tc.withID)
			s.createStream(0)
			if !tc.withID {
				s.replaceInitialServerConnectionID("")
			}
			s.defaultPath.statelessResetToken[0] = 42
			oldToken := bytes.Clone(s.defaultPath.statelessResetToken)
			s.finishStartProbing(c, nil, s.stats.start)
			path := s.pathValidator.path
			if path == nil {
				t.Fatal("missing validation path")
			}
			finishProbeWrite(t, path)
			if !s.isValidStatelessResetToken(oldToken) {
				t.Fatal("probe changed the default path")
			}
			s.isPathDegrading = true
			s.bufferedPackets.PushBack([]byte("queued"))
			s.pathValidator.onPathResponse(s.pathValidator.probingData[0][:], path.reader)
			if s.err != nil || s.reader != path.reader || s.writer != path.writer || s.defaultPath.selfAddress != c.local {
				t.Fatal("failed to promote validated path", s.err)
			}
			if s.isPathDegrading || s.stats.numForwardProgressAfterPathDegrading != 1 || !s.alternativePath.serverConnectionID.isEmpty() {
				t.Fatal("incomplete migration")
			}
			if s.isValidStatelessResetToken(oldToken) {
				t.Fatal("new path accepted the old reset token")
			}
			if tc.withID {
				if !s.bufferedPackets.Empty() || s.packetCreator.serverConnectionID != "new" || len(s.defaultPath.statelessResetToken) != 16 || s.defaultPath.statelessResetToken[0] != 1 {
					t.Fatal("failed to replace ID and reset token or discard queued packets")
				}
			} else if s.bufferedPackets.Empty() || !s.packetCreator.serverConnectionID.isEmpty() || s.defaultPath.statelessResetToken != nil {
				t.Fatal("without a CID manager only the old reset token should be discarded")
			}
		})
	}
}

func TestPathValidationCIDAndReset(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.finishStartProbing(c, nil, s.stats.start)
	path := s.pathValidator.path
	finishProbeWrite(t, path)
	s.retirePeerIssuedConnectionIDsNoLongerOnPath()
	if len(s.peerIssuedCIDManager.toBeRetiredConnectionIDData) != 0 {
		t.Fatal("retired active probing CID")
	}
	alt := s.alternativePath.statelessResetToken
	s.lastReceivedPacketInfo.reader = s.reader
	if !s.isValidStatelessResetToken(s.defaultPath.statelessResetToken) || s.isValidStatelessResetToken(alt) {
		t.Fatal("default path used alternate token")
	}
	s.lastReceivedPacketInfo.reader = &chromiumPacketReader{}
	if s.isValidStatelessResetToken(s.defaultPath.statelessResetToken) || s.isValidStatelessResetToken(alt) {
		t.Fatal("old socket accepted a reset token")
	}
	s.lastReceivedPacketInfo.reader = path.reader
	if s.isValidStatelessResetToken(s.defaultPath.statelessResetToken) || !s.isValidStatelessResetToken(alt) {
		t.Fatal("probing path used wrong reset token")
	}
	s.onAuthenticatedIETFStatelessResetPacket()
	if s.err != nil || !c.closed || s.pathValidator.path != nil || s.stats.numStatelessResetsOnAlternatePath != 1 {
		t.Fatal("alternate reset closed main session or leaked probe", s.err)
	}
	if !s.alternativePath.serverConnectionID.isEmpty() || len(s.peerIssuedCIDManager.toBeRetiredConnectionIDData) != 1 || s.peerIssuedCIDManager.toBeRetiredConnectionIDData[0].sequenceNumber != 1 {
		t.Fatal("abandoned CID not retired")
	}
	s.lastReceivedPacketInfo.reader = s.reader
	s.onAuthenticatedIETFStatelessResetPacket()
	if s.err == nil {
		t.Fatal("default reset ignored")
	}
}

func TestPathValidationCIDReplacement(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.finishStartProbing(c, nil, s.stats.start)
	finishProbeWrite(t, s.pathValidator.path)
	for _, f := range []newConnectionIDFrame{
		{sequenceNumber: 2, retirePriorTo: 2, connectionID: "first", statelessResetToken: [16]byte{2}},
		{sequenceNumber: 3, retirePriorTo: 2, connectionID: "second", statelessResetToken: [16]byte{3}},
	} {
		if code, _, dup := s.peerIssuedCIDManager.onNewConnectionIDFrame(f); dup || code != qNoError {
			t.Fatal(dup, code)
		}
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.packetCreator.serverConnectionID != "second" || s.defaultPath.statelessResetToken[0] != 3 || s.alternativePath.serverConnectionID != "first" || s.alternativePath.statelessResetToken[0] != 2 || s.stats.numRetireConnectionIDSent != 2 {
		t.Fatal("default and probing paths must rotate independently")
	}
}

func TestPathValidationRejectsSocket(t *testing.T) {
	for _, mode := range []string{"no-id", "same-port", "other-ip", "other-port", "other-local", "missing-local"} {
		t.Run(mode, func(t *testing.T) {
			s, c := pathTestSession(t, mode != "no-id")
			switch mode {
			case "same-port":
				c.local = s.defaultPath.selfAddress
			case "other-ip":
				c.remote = netip.MustParseAddrPort("127.0.0.2:3128")
			case "other-port":
				c.remote = netip.MustParseAddrPort("127.0.0.1:3130")
			case "other-local":
				c.local = netip.MustParseAddrPort("127.0.0.2:31201")
			case "missing-local":
				c.local = netip.AddrPort{}
			}
			s.finishStartProbing(c, nil, s.stats.start)
			if !c.closed || c.writes.Load() != 0 || s.err != nil || s.pathValidator.path != nil || s.stats.numClientProbingAttempts != 0 {
				t.Fatal("unusable socket must be rejected before sending any packet")
			}
		})
	}
}

func TestPathValidationPinnedPreferredAddress(t *testing.T) {
	s, c := pathTestSession(t, true)
	m := s.migration
	m.cancelDial = nil
	s.receivedServerPreferredAddress = m.peer
	s.connectionMigrationDisabled = true
	s.pool = newRunningSessionPool(t)
	s.pool.Dial = func(context.Context, string, netip.AddrPort) (net.Conn, error) { return c, nil }
	s.onTestSequence(func() { s.onHandshakeComplete(s.stats.start) })
	deadline := time.Now().Add(time.Second)
	for testResult(s, func() bool { return m.cancelDial != nil }) {
		if time.Now().After(deadline) {
			t.Fatal("equal preferred address did not trigger a probe")
		}
		time.Sleep(time.Millisecond)
	}
	path := s.pathValidator.path
	finishProbeWrite(t, path)
	s.pathValidator.onPathResponse(s.pathValidator.probingData[0][:], path.reader)

	if s.defaultPath.selfAddress != c.local || s.err != nil || !s.stats.serverPreferredAddressValidated || s.reader != path.reader || s.writer != path.writer || s.packetCreator.serverConnectionID != "new" || s.defaultPath.statelessResetToken[0] != 1 {
		t.Fatal("preferred path not activated", s.err)
	}
	if m.packetReaders[0].reader.processReadResult(s, datagramRead{err: net.ErrClosed}, s.stats.start) || s.err != nil {
		t.Fatal("previous socket read error terminated active path", s.err)
	}
}

func TestPathValidationDialerReturnsCurrentSocket(t *testing.T) {
	s, c := pathTestSession(t, true)
	m := s.migration
	m.cancelDial = nil
	s.reader.socket = c
	s.pool = newRunningSessionPool(t)
	s.pool.Dial = func(context.Context, string, netip.AddrPort) (net.Conn, error) { return c, nil }
	s.onTestSequence(func() { s.onPathDegrading() })
	deadline := time.Now().Add(time.Second)
	for testResult(s, func() bool { return m.cancelDial != nil }) {
		if time.Now().After(deadline) {
			t.Fatal("probe dial not completed")
		}
		time.Sleep(time.Millisecond)
	}
	if c.closed || s.pathValidator.path != nil || c.writes.Load() != 0 {
		t.Fatal("reused socket was closed or probed")
	}
}

func startMigrationProbe(t *testing.T, s *Session, alternate connectionID) (*pathValidationContext, quicFrame, uint64) {
	t.Helper()
	path := &pathValidationContext{preferred: true, reader: newChromiumPacketReader(&probeConn{}), writer: &chromiumPacketWriter{pending: make(chan []byte, 1)}}
	s.migration = &clientMigration{packetReaders: []*pathValidationContext{{reader: s.reader, writer: s.writer}}}
	s.alternativePath = pathState{selfAddress: path.self, serverConnectionID: alternate}
	s.pathValidator.startPathValidation(path, s.stats.start)
	if len(path.writer.pending) != 1 {
		t.Fatal("missing challenge on the candidate socket")
	}
	wire := <-path.writer.pending
	saved := s.framer.expectedClientConnectionIDLength
	s.framer.expectedClientConnectionIDLength = uint8(len(alternate))
	header, frames := readApplicationFrames(t, s, wire)
	s.framer.expectedClientConnectionIDLength = saved
	if header.destinationConnectionID != alternate || len(frames) == 0 || frames[0].typ != framePathChallenge || len(frames[0].data) != 8 {
		t.Fatal("wrong challenge packet", header, frames)
	}
	validate := quicFrame{typ: framePathResponse, data: bytes.Clone(frames[0].data)}
	path.writer.onWriteComplete(datagramWrite{n: len(wire)})
	return path, validate, header.packetNumber
}

type migrationStreamRequest struct {
	*testStreamRequest
	data []byte
}

func (r *migrationStreamRequest) OnRequestCompleteSuccess(st *Stream) {
	r.testStreamRequest.OnRequestCompleteSuccess(st)
	st.WriteOrBufferData(r.data, true)
}

// A MAX_STREAMS callback can write several packets before the next frame
// in the same datagram promotes a path whose connection ID is longer.
func TestMigrationDuringStreamBatch(t *testing.T) {
	s := activeTestSession(t)
	s.defaultPath.serverConnectionID = "old"
	s.packetCreator.setServerConnectionID("old")
	old := &chromiumPacketWriter{pending: make(chan []byte, 2)}
	s.writer = old
	defer old.releaseBatch()
	path, validate, probeNumber := startMigrationProbe(t, s, "longer")
	req := &migrationStreamRequest{newTestStreamRequest(), bytes.Repeat([]byte("abc"), 1000)}
	s.streamRequests.PushBack(req)
	grant := quicFrame{typ: frameMaxStreams, streamCount: 2}
	if err := s.receiveTestFramesOn(t, path.reader, 1, grant, validate); err != nil {
		t.Fatal(err)
	}
	if req.stream == nil || s.writer != path.writer || !s.writer.forceWriteBlocked {
		t.Fatal("the stream grant must precede path promotion")
	}
	if len(old.pending) != 1 {
		t.Fatalf("previous writer got %d submissions, want one", len(old.pending))
	}
	if old.batch == nil || old.batch.count != 3 {
		t.Fatal("missing datagrams in the previous writer's batch")
	}
	if !bytes.Equal(<-old.pending, old.batch.packet(0)) {
		t.Fatal("the previous writer did not start with the first packet")
	}
	s.framer.expectedClientConnectionIDLength = uint8(len("old"))
	var got []byte
	for i := 0; i < old.batch.count; i++ {
		header, frames := readApplicationFrames(t, s, old.batch.packet(i))
		if header.packetNumber != probeNumber+1+uint64(i) || header.destinationConnectionID != "old" {
			t.Fatal("datagram sent on the wrong path or out of order", header)
		}
		for _, frame := range frames {
			if frame.typ == frameStream {
				got = append(got, frame.data...)
			}
		}
	}
	if !bytes.Equal(got, req.data) {
		t.Fatalf("received %d of %d stream bytes", len(got), len(req.data))
	}
}

func TestMigrationDuringControlPacket(t *testing.T) {
	for _, alternate := range []connectionID{"new", "longer"} {
		for _, stopFirst := range []bool{false, true} {
			s, _, st := decoderWriteSession(t)
			s.defaultPath.serverConnectionID = "old"
			s.packetCreator.setServerConnectionID("old")
			old := s.writer
			path, validate, probeNumber := startMigrationProbe(t, s, alternate)
			stop := quicFrame{typ: frameStopSending, id: st.id, value: 0x10c}
			recv := []quicFrame{validate, stop}
			if stopFirst {
				recv[0], recv[1] = stop, validate
			}
			if err := s.receiveTestFramesOn(t, path.reader, 1, recv...); err != nil {
				t.Fatal("migration and STOP_SENDING", err)
			}
			if s.writer != path.writer || !s.writer.forceWriteBlocked || s.reader != path.reader || s.pathValidator.path != nil || len(s.writer.pending) != 0 {
				t.Fatal("migration did not take effect during frame processing")
			}
			oldCount := len(old.pending)
			s.lastReceivedPacketInfo.reader = nil
			s.writeToNewSocket(path, s.stats.start)
			if s.err != nil || s.writer.forceWriteBlocked || len(s.writer.pending) != 1 {
				t.Fatal("missing first send", s.err)
			}
			wantOld := stopFirst && len(alternate) != len("old")
			if (oldCount == 1) != wantOld {
				t.Fatalf("%q stop first %t: %d old writes", alternate, stopFirst, oldCount)
			}
			if wantOld {
				s.framer.expectedClientConnectionIDLength = uint8(len("old"))
				header, frames := readApplicationFrames(t, s, <-old.pending)
				if header.destinationConnectionID != "old" || header.packetNumber != probeNumber+1 || len(frames) == 0 || frames[0].typ != frameAck {
					t.Fatal("wrong control packet on previous socket", header, frames)
				}
			}
			s.framer.expectedClientConnectionIDLength = uint8(len(alternate))
			header, frames := readApplicationFrames(t, s, <-s.writer.pending)
			if header.destinationConnectionID != alternate || header.packetNumber != probeNumber+uint64(1+oldCount) || len(frames) == 0 {
				t.Fatal("wrong packet on new socket", header, frames)
			}
		}
	}
}

func TestMigrationReverseChallenge(t *testing.T) {
	for _, mode := range []string{"same-packet", "challenge-first", "bundled", "next-packet", "wrong-reader", "busy", "closed", "replaced"} {
		t.Run(mode, func(t *testing.T) {
			s, _, st := decoderWriteSession(t)
			s.defaultPath.serverConnectionID = "old"
			s.packetCreator.setServerConnectionID("old")
			path, validate, _ := startMigrationProbe(t, s, "new")
			w := path.writer
			if mode == "busy" {
				// Leave a non-challenge probe in flight during promotion.
				if !s.sendPathResponse([]byte("previous"), path.reader, s.stats.start) || len(w.pending) != 1 {
					t.Fatal("failed to prime the candidate writer")
				}
				<-w.pending
			}
			challenge := quicFrame{typ: framePathChallenge, data: []byte("12345678")}
			second := quicFrame{typ: framePathChallenge, data: []byte("87654321")}
			frames := []quicFrame{validate, challenge, second}
			switch mode {
			case "challenge-first":
				frames[0], frames[1] = frames[1], frames[0]
			case "bundled":
				frames = append([]quicFrame{{typ: frameStopSending, id: st.id, value: 0x10c}}, frames...)
			case "next-packet", "wrong-reader":
				frames = frames[:1]
			}
			if err := s.receiveTestFramesOn(t, path.reader, 1, frames...); err != nil {
				t.Fatal(err)
			}
			if mode == "next-packet" {
				if err := s.receiveTestFramesOn(t, path.reader, 2, challenge); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "wrong-reader" {
				s.lastReceivedPacketInfo.reader = &chromiumPacketReader{}
				s.hasPathChallengeInCurrentPacket = false
				f := s.scopedPacketFlusher(nil, s.stats.start)
				if !s.onPathChallengeFrame(challenge) {
					t.Fatal(s.err)
				}
				f.clear()
			}
			wantSaved := mode == "same-packet" || mode == "closed" || mode == "replaced"
			if (path.pendingResponse != nil) != wantSaved || wantSaved && string(path.pendingResponse) != "12345678" {
				t.Fatalf("saved a different or duplicate challenge: %q", path.pendingResponse)
			}
			s.lastReceivedPacketInfo.reader = nil
			if mode == "closed" {
				s.err = net.ErrClosed
				s.migration = nil
			}
			if mode == "replaced" {
				s.writer = &chromiumPacketWriter{pending: make(chan []byte, 1), forceWriteBlocked: true}
				s.migration.packetReaders = append(s.migration.packetReaders, &pathValidationContext{writer: s.writer})
			}
			s.writeToNewSocket(path, s.stats.start)
			if path.pendingResponse != nil {
				t.Fatal("challenge survived the posted write")
			}
			if mode == "replaced" && !s.writer.forceWriteBlocked {
				t.Fatal("stale callback unblocked a later migration")
			}
			if mode == "closed" || mode == "replaced" || mode == "busy" {
				if len(w.pending) != 0 || len(s.writer.pending) != 0 {
					t.Fatal("sent on an unavailable path")
				}
				return
			}
			if len(w.pending) != 1 {
				t.Fatal("missing post-migration packet")
			}
			// In challenge-first the response was already in flight on
			// the probe before it became the new default path.
			if s.migration.sendPacketAfterMigration != (mode == "challenge-first") {
				t.Fatal("first packet on the new path left a migration PING pending")
			}
			s.framer.expectedClientConnectionIDLength = 3
			header, packet := readApplicationFrames(t, s, <-w.pending)
			if header.destinationConnectionID != "new" {
				t.Fatal("response sent with previous CID")
			}
			count := 0
			for _, frame := range packet {
				if frame.typ == framePathResponse {
					count++
					if string(frame.data) != "12345678" {
						t.Fatal("replied to the wrong challenge")
					}
				}
			}
			want := 1
			if mode == "next-packet" || mode == "wrong-reader" {
				want = 0
			}
			if count != want {
				t.Fatalf("got %d responses, want %d", count, want)
			}
		})
	}
}

// Both active IDs can be retired before the pending PATH_RESPONSE
// arrives. A sole replacement belongs to the default path. Promoting
// the probe with an empty destination ID would block further writes.
func TestPathValidationRetiresBothIDsWithOneReplacement(t *testing.T) {
	s, c := pathTestSession(t, true)
	s.createStream(0)
	original, reader, writer := s.defaultPath.selfAddress, s.reader, s.writer
	s.finishStartProbing(c, nil, s.stats.start)
	m := s.migration
	path := s.pathValidator.path
	finishProbeWrite(t, path)
	challenge := s.pathValidator.probingData[0]
	code, _, dup := s.peerIssuedCIDManager.onNewConnectionIDFrame(newConnectionIDFrame{
		sequenceNumber: 2, retirePriorTo: 2, connectionID: "fresh", statelessResetToken: [16]byte{2},
	})
	if dup || code != qNoError {
		t.Fatal("rotation", dup, code)
	}
	s.peerIssuedCIDManager.retireConnectionIDAlarm.fire()
	if s.packetCreator.serverConnectionID != "fresh" || !s.alternativePath.serverConnectionID.isEmpty() || s.stats.numRetireConnectionIDSent != 2 {
		t.Fatal("replacement ID did not go to the default path")
	}
	s.pathValidator.onPathResponse(challenge[:], path.reader)
	if !path.validated || !c.closed || s.pathValidator.path != nil || len(m.packetReaders) != 1 || m.packetReaders[0].reader != reader {
		t.Fatal("candidate with retired ID was promoted or left open")
	}
	if s.err != nil || s.reader != reader || s.writer != writer || s.defaultPath.selfAddress != original ||
		s.isMissingDestinationConnectionID() || s.packetCreator.serverConnectionID != "fresh" || s.defaultPath.statelessResetToken[0] != 2 {
		t.Fatal("default path lost its replacement ID", s.err)
	}
}

func TestQueuedChallengeKeepsReceivingPath(t *testing.T) {
	s := activeTestSession(t)
	s.cryptoStream.state = handshakeStart
	path := &pathValidationContext{reader: &chromiumPacketReader{}, writer: &chromiumPacketWriter{pending: make(chan []byte, 1)}}
	s.migration = &clientMigration{}
	s.pathValidator = pathValidator{conn: &s.quicConnection, path: path}
	wire := peerPacket(t, s, 8, quicFrame{typ: framePathChallenge, data: []byte("12345678")})
	key := s.framer.decrypter[application]
	s.framer.decrypter[application] = nil
	s.encryptionLevel = initial
	now := s.stats.start
	s.processUDPPacket(path.reader, wire, now, now)
	if s.err != nil || len(s.undecryptablePackets) != 1 {
		t.Fatal("missing queued challenge", s.err)
	}
	s.installDecrypter(application, key)
	s.encryptionLevel = application
	next := peerPacket(t, s, 7, quicFrame{typ: framePing}, quicFrame{typ: framePadding, value: 2})
	s.processUDPPacket(s.reader, next, now, now)
	if s.err != nil || len(path.writer.pending) != 1 {
		t.Fatal("response not sent on the original path", s.err)
	}
	_, frames := readApplicationFrames(t, s, <-path.writer.pending)
	if len(frames) == 0 || frames[0].typ != framePathResponse || string(frames[0].data) != "12345678" {
		t.Fatal("invalid response", frames)
	}
}

func TestPathProbesRemoveSoftPacketLimit(t *testing.T) {
	for _, response := range []bool{false, true} {
		s := activeTestSession(t)
		p := &s.packetCreator
		path := &pathValidationContext{reader: &chromiumPacketReader{}, writer: &chromiumPacketWriter{pending: make(chan []byte, 1)}}
		s.migration = &clientMigration{}
		s.pathValidator = pathValidator{conn: &s.quicConnection, path: path}
		maximum := s.maxPacketLength()
		if !p.setSoftMaxPacketLength(128) {
			t.Fatal("soft limit")
		}
		payload := []byte("12345678")
		if response {
			s.sendPathResponse(payload, path.reader, s.stats.start)
		} else {
			s.sendPathChallenge(path, payload, s.stats.start)
		}
		if len(path.writer.pending) != 1 || len(<-path.writer.pending) != maximum || s.maxPacketLength() != maximum {
			t.Fatalf("response=%v: probe inherited coalescing limit", response)
		}
	}
}
