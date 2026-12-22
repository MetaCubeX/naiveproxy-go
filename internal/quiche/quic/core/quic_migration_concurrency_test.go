package core

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	waitReadPacket int32 = iota + 1
	waitBeforeSend
	waitAfterSend
	waitBeforeClose
	dropWrites
)

type migrationGate struct {
	net.Conn
	action                             atomic.Int32
	entered, received, release, closed chan struct{}
	closeOnce                          sync.Once
}

func newMigrationGate() *migrationGate {
	return &migrationGate{entered: make(chan struct{}), received: make(chan struct{}, 1), release: make(chan struct{}), closed: make(chan struct{})}
}

func (g *migrationGate) wrap(c net.Conn) net.Conn {
	g.Conn = c
	return g
}

func (g *migrationGate) pause() bool {
	close(g.entered)
	select {
	case <-g.release:
		return true
	case <-g.closed:
		return false
	}
}

func (g *migrationGate) Write(data []byte) (int, error) {
	if g.action.Load() == dropWrites {
		return len(data), nil
	}
	if g.action.CompareAndSwap(waitBeforeSend, 0) && !g.pause() {
		return 0, net.ErrClosed
	}
	n, err := g.Conn.Write(data)
	if g.action.CompareAndSwap(waitAfterSend, 0) && !g.pause() {
		return n, net.ErrClosed
	}
	return n, err
}

func (g *migrationGate) Read(data []byte) (int, error) {
	n, err := g.Conn.Read(data)
	if n > 0 {
		select {
		case g.received <- struct{}{}:
		default:
		}
	}
	if n > 0 && g.action.CompareAndSwap(waitReadPacket, 0) && !g.pause() {
		return 0, net.ErrClosed
	}
	return n, err
}

func (g *migrationGate) Close() error {
	g.closeOnce.Do(func() {
		if g.action.Load() == waitBeforeClose {
			g.pause()
		}
		close(g.closed)
	})
	return g.Conn.Close()
}

func waitMigrationEvent(t *testing.T, event <-chan struct{}, msg string) {
	t.Helper()
	select {
	case <-event:
	case <-time.After(2 * time.Second):
		t.Fatal(msg)
	}
}

func loopbackRedial(ctx context.Context, endpoint string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "udp", endpoint)
}

func TestQUICInteropPortMigrationLateDialResult(t *testing.T) {
	p := echoServer(t)
	for _, mode := range []string{"success", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			original := newMigrationGate()
			g := newMigrationGate()
			var dialing context.Context
			s := dialWrappedMigrationSession(t, p, original.wrap, func(ctx context.Context, target string) (net.Conn, error) {
				c, err := loopbackRedial(ctx, target)
				if err != nil {
					return nil, err
				}
				g.wrap(c)
				dialing = ctx
				close(g.entered)
				<-ctx.Done()
				<-g.release
				if mode == "canceled" {
					return g, ctx.Err()
				}
				return g, nil
			})
			p.echo(t, s, []byte("before late dial completion"))
			triggerPathDegrading(s)
			waitMigrationEvent(t, g.entered, "dial not started")
			original.action.Store(waitBeforeClose)
			go s.Close()
			// Pause the host Close. Waiting for it before cancellation can
			// deadlock when the host needs the dial to release its resources.
			select {
			case <-original.entered:
				if dialing.Err() == nil {
					t.Error("active socket began closing before probe cancellation")
				}
			case <-time.After(2 * time.Second):
				t.Error("original socket not closing")
			}
			close(original.release)
			waitMigrationEvent(t, s.Done(), "Close waited on canceled dial")
			close(g.release)
			waitMigrationEvent(t, g.closed, "late socket leaked after close")
		})
	}
}

func TestQUICInteropPortMigrationDelayedWrite(t *testing.T) {
	p := migrationPeer(t)
	for _, mode := range []string{"timeout", "close", "delayed-result"} {
		t.Run(mode, func(t *testing.T) {
			g := newMigrationGate()
			g.action.Store(waitBeforeSend)
			if mode == "delayed-result" {
				g.action.Store(waitAfterSend)
			}
			s := dialMigrationSession(t, p, func(ctx context.Context, target string) (net.Conn, error) {
				c, err := loopbackRedial(ctx, target)
				if err != nil {
					return nil, err
				}
				return g.wrap(c), nil
			})
			original := SocketAddress(s.LocalAddr())
			expectSourcePort(t, s, nil, original.Port())
			st, err := s.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			triggerPathDegrading(s)
			waitMigrationEvent(t, g.entered, "probe did not write")
			switch mode {
			case "timeout":
				expectSourcePort(t, s, nil, original.Port())
				awaitProbe(t, s, 1)
				waitMigrationEvent(t, g.closed, "expired probe still open")
				expectSourcePort(t, s, st, original.Port())
			case "close":
				go s.Close()
				waitMigrationEvent(t, s.Done(), "blocked probing Write survived close")
				waitMigrationEvent(t, g.closed, "probe remained open after close")
			case "delayed-result":
				waitMigrationEvent(t, g.received, "probe reply not received")
				expectSourcePort(t, s, nil, original.Port())
				close(g.release)
				awaitProbe(t, s, 1)
				current := SocketAddress(s.LocalAddr())
				if current == original {
					t.Fatal("reply failed to validate path after write completion")
				}
				expectSourcePort(t, s, st, current.Port())
				expectSourcePort(t, s, nil, current.Port())
			}
		})
	}
}

func TestQUICInteropPortMigrationOriginalSocket(t *testing.T) {
	p := migrationPeer(t)
	for _, mode := range []string{"late-read", "late-write", "blackhole"} {
		t.Run(mode, func(t *testing.T) {
			g := newMigrationGate()
			s := dialWrappedMigrationSession(t, p, g.wrap, loopbackRedial)
			original := SocketAddress(s.LocalAddr())
			expectSourcePort(t, s, nil, original.Port())
			st, err := s.OpenStream(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			switch mode {
			case "late-read":
				g.action.Store(waitReadPacket)
			case "late-write":
				g.action.Store(waitAfterSend)
			case "blackhole":
				g.action.Store(dropWrites)
			}
			sendSourceRequest(t, s, st)
			if mode != "blackhole" {
				waitMigrationEvent(t, g.entered, "original socket was not held")
				triggerPathDegrading(s)
			}
			awaitProbe(t, s, 1)
			current := SocketAddress(s.LocalAddr())
			if current == original {
				t.Fatal("path did not migrate")
			}
			if mode == "blackhole" {
				expectSourceReply(t, st, current.Port())
			} else {
				close(g.release)
				// The preceding request can be delivered before the switch or
				// retransmitted on the new path. The next must use the new port.
				expectSourceReply(t, st, original.Port(), current.Port())
			}
			if err := g.SetReadDeadline(time.Now()); err != nil {
				t.Fatal(err)
			}
			expectSourcePort(t, s, nil, current.Port())
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			waitMigrationEvent(t, g.closed, "original socket leaked after migration")
		})
	}
}

func TestPortMigrationProbeReaderDeliveryOrder(t *testing.T) {
	for _, mode := range []string{"challenge-first", "response-first", "timeout"} {
		t.Run(mode, func(t *testing.T) {
			s, c := pathTestSession(t, true)
			s.createStream(0)
			s.finishStartProbing(c, nil)
			m := s.migration
			path := s.pathValidator.path
			path.reader.completed <- datagramRead{n: 7}
			r, packet := m.readIfReady(s.pathValidator.path)
			if r != path.reader || packet.n != 7 {
				t.Fatal("a pending write held the reply behind newer packets")
			}
			s.lastReceivedPacketInfo.reader = r
			nonce := []byte("12345678")
			challenge := func() {
				if !s.onPathChallengeFrame(pathChallengeFrame{dataBuffer: pathFrameBuffer(nonce)}) {
					t.Fatal(s.err)
				}
				nonce[0] = 'x' // the reader can reuse its buffer immediately
			}
			if mode == "challenge-first" {
				challenge()
			}
			if !s.onPathResponseFrame(pathResponseFrame{dataBuffer: s.pathValidator.probingData[0]}) {
				t.Fatal(s.err)
			}
			if mode != "challenge-first" {
				challenge()
			}
			s.lastReceivedPacketInfo.reader = nil

			if !path.validated || !s.pathValidator.retryTimer.isSet() || s.reader == path.reader || path.pendingResponse == nil || string(path.pendingResponse[:]) != "12345678" {
				t.Fatal("lost reverse challenge, write deadline, or original path")
			}
			if mode == "timeout" {
				for i := 0; i <= maxPathValidationRetries; i++ {
					s.pathValidator.fireRetryTimer()
				}
				if !c.closed || s.pathValidator.path != nil || s.reader == path.reader || s.err != nil {
					t.Fatal("stalled write promoted or leaked a candidate")
				}
				return
			}
			finishProbeWrite(t, path)

			if s.reader != path.reader || path.pendingResponse != nil || !path.writer.isWriteBlocked() || s.pathValidator.path != nil {
				t.Fatal("probe completion did not hand off response and socket")
			}
			s.framer.expectedClientConnectionIDLength = uint8(len(s.packetCreator.serverConnectionID))
			_, frames := readApplicationFrames(t, s, path.writer.packet)
			if len(frames) != 2 || frames[0].typ != framePathResponse || string(frames[0].pathResponseFrame.dataBuffer[:]) != "12345678" || frames[1].typ != framePadding {
				t.Fatal("missing padded response on the candidate socket", frames)
			}
			finishProbeWrite(t, path)
			if n := c.writes.Load(); n != 2 {
				t.Fatalf("got %d writes, want one challenge and one response", n)
			}
		})
	}
}

func TestPortMigrationReaderYield(t *testing.T) {
	for _, mode := range []string{"validating", "migrated"} {
		t.Run(mode, func(t *testing.T) {
			runner := newTestRunner(t)
			s := activeTestSession(t)
			m := new(clientMigration)
			s.migration = m
			var readers []*chromiumPacketReader
			add := func(count int) *pathValidationContext {
				r := &chromiumPacketReader{visitor: s, readPending: true,
					completed: make(chan datagramRead, count), resume: make(chan struct{}, count)}
				for i := 0; i < count; i++ {
					r.completed <- datagramRead{}
				}
				readers = append(readers, r)
				return &pathValidationContext{reader: r, writer: &chromiumPacketWriter{forceWriteBlocked: true}}
			}
			// One asynchronous completion, a full synchronous burst and
			// one packet that must wait for the other readers' callbacks.
			m.packetReaders = []*pathValidationContext{add(yieldAfterPacketsRead + 2)}
			if mode == "validating" {
				s.pathValidator.path = add(1)
			} else {
				m.packetReaders = append(m.packetReaders, add(1), add(1))
			}
			active := m.packetReaders[len(m.packetReaders)-1]
			s.reader, s.writer = active.reader, active.writer
			s.taskRunner = runner
			s.io.active.Store(true)
			// All readers have signaled before the first task runs. Observe
			// one posted task per socket without injecting any more wake-ups.
			next := 0
			done := make(chan struct{})
			var observe func()
			observe = func() {
				if len(readers[0].completed) == 0 || len(readers[next].resume) == 0 {
					t.Errorf("reader %d did not get a turn before the first reader resumed", next)
				}
				next++
				if next < len(readers) {
					runner.PostTask(observe)
					return
				}
				close(done)
			}
			runner.Call(func() {
				s.signal()
				runner.PostTask(observe)
			})
			<-done
			runner.Call(func() {
				s.io.active.Store(false)
				if len(readers[0].completed) != 0 {
					t.Error("first reader failed to resume after yielding")
				}
			})
		})
	}
}
