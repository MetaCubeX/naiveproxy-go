package http

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// Manual I/O tests install an already active session without running
// InsertSession's TLS checks or sending a connection preface.
func poolForTestSession(s *spdySession) *spdySessionPool {
	pool := newSpdySessionPool(nil, nil, 0, nil)
	pool.sessions[s] = struct{}{}
	pool.mapKeyToAvailableSession(s.spdySessionKey, s)
	return pool
}

func TestCloseIdleWithPendingRequest(t *testing.T) {
	var f wire.Framer
	settings := f.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{decoder.MaxConcurrentStreams: 0}})
	s, _ := pipeSession(t, settings)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	done := make(chan error, 1)
	var request spdyStreamRequest
	var rv error
	s.call(func() { rv = request.StartRequest(ctx, s, base.DefaultPriority, func(err error) { done <- err }) })
	if rv != base.ERR_IO_PENDING {
		t.Fatalf("stream request returned %v", rv)
	}
	s.call(s.pool.CloseCurrentIdleSessions)
	s.call(s.pool.CloseCurrentIdleSessions)
	if s.CanOpenStream() {
		t.Fatal("pending stream should not prevent idle drain")
	}
	if err := <-done; !errors.Is(err, base.ERR_ABORTED) {
		t.Fatalf("waiting stream returned %v", err)
	}

	active, _ := pipeSession(t, nil)
	stream, err := active.RequestStream(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	active.call(active.pool.CloseCurrentIdleSessions)
	if !active.CanOpenStream() {
		t.Fatal("created stream was treated as idle")
	}
	_ = stream.Close()
}

type checkingSocket struct {
	testutil.SSLClientSocket
	securityCheck func() int
	readSettings  bool
}

func (c *checkingSocket) GetSSLInfo(info *ssl.Info) bool {
	info.ConnectionStatus = c.securityCheck()
	return true
}
func (c *checkingSocket) PeerApplicationSettings() []byte {
	c.readSettings = true
	return c.ALPS
}

func TestPostInsertionChecks(t *testing.T) {
	pool := testSessionPool(t, serverproperties.NewServerProperties())
	key := SpdySessionKey{HostPortPair: base.HostPortPair{Host: "proxy.test", Port: 443}, ProxyChain: base.DirectProxyChain(), NetworkAnonymizationKey: base.CreateTransient()}
	var framer wire.Framer
	badSettings := framer.SerializeSettings(&wire.SettingsIR{IsAck: true})
	for _, tc := range []struct {
		status int
		alps   []byte
		want   error
	}{
		{4<<20 | 0xc02f, badSettings, base.ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY},
		{5<<20 | 0x002f, badSettings, base.ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY},
		{5<<20 | 0xc02f, badSettings, base.ERR_HTTP2_PROTOCOL_ERROR},
		{6<<20 | 0x1301, nil, nil},
	} {
		client, peer := net.Pipe()
		checked := false
		socket := &checkingSocket{SSLClientSocket: testutil.SSLClientSocket{Runner: pool.runner, Conn: client, ALPS: tc.alps}, securityCheck: func() int {
			checked = true
			current := pool.getCurrentSessions()
			if len(current) != 1 || pool.FindAvailableSession(key) != current[0] {
				t.Error("transport check ran before insertion")
			}
			return tc.status
		}}
		var entry *spdySession
		var err error
		pool.runner.Call(func() { entry, err = pool.CreateAvailableSessionFromSocket(key, socket) })
		if socket.readSettings != (tc.want != base.ERR_HTTP2_INADEQUATE_TRANSPORT_SECURITY) {
			t.Fatalf("status %#x: ALPS read=%t", tc.status, socket.readSettings)
		}
		_ = peer.SetDeadline(time.Now().Add(3 * time.Second))
		if !checked || err != tc.want {
			t.Fatalf("checked=%v err=%v want=%v", checked, err, tc.want)
		}
		if err != nil {
			if entry != nil || pool.FindAvailableSession(key) != nil || len(pool.getCurrentSessions()) != 1 {
				t.Fatal("a failed insertion should drain without retaining the key")
			}
			// net.Pipe holds the write pump at the preface until this read.
			if n, err := io.Copy(io.Discard, peer); err != nil || n <= int64(len(wire.ConnectionHeaderPrefix)) {
				t.Fatalf("could not read draining session: %d, %v", n, err)
			}
			if len(pool.getCurrentSessions()) != 0 {
				t.Fatal("draining session retained after the last write")
			}
		} else {
			if entry == nil || pool.FindAvailableSession(key) != entry {
				t.Fatal("retry lost session")
			}
			pool.runner.Call(pool.Close)
		}
		_ = peer.Close()
	}
}

func TestAlpsSettingCanDrainInsertedSession(t *testing.T) {
	pool := testSessionPool(t, serverproperties.NewServerProperties())
	client, peer := net.Pipe()
	defer peer.Close()
	var framer wire.Framer
	// The decoder accepts the SETTINGS frame. HandleSetting rejects its
	// value and drains the session, but ParseAlps still returns OK.
	alps := framer.SerializeSettings(&wire.SettingsIR{Values: wire.SettingsMap{wire.EnableConnectProtocol: 2}})
	var session *spdySession
	var err error
	pool.runner.Call(func() {
		session, err = pool.CreateAvailableSessionFromSocket(SpdySessionKey{}, &testutil.SSLClientSocket{Runner: pool.runner, Conn: client, ALPS: alps})
	})
	if err != nil || session == nil || pool.FindAvailableSession(SpdySessionKey{}) != nil {
		t.Fatalf("insertion returned %v, %v", session, err)
	}
	var request spdyStreamRequest
	if err := request.StartRequest(context.Background(), session, base.DefaultPriority, nil); err != base.ERR_CONNECTION_CLOSED {
		t.Fatalf("stream request on draining session returned %v", err)
	}
	if err := session.Err(); err != base.ERR_HTTP2_PROTOCOL_ERROR {
		t.Fatalf("lost actual session error: %v", err)
	}
}

func TestCanceledStreamRequests(t *testing.T) {
	s, _ := pipeSession(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var r spdyStreamRequest
	for i := 0; i < 2; i++ {
		if err := r.StartRequest(ctx, s, base.DefaultPriority, nil); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	}
	s.call(s.pool.CloseCurrentIdleSessions)
	if s.CanOpenStream() {
		t.Fatal("canceled requests kept an idle session alive")
	}
}

func TestSessionUnmapAfterReplacement(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		old, peer := pipeSession(t, nil)
		pool, key := old.pool, old.spdySessionKey
		first := openStream(t, old, peer, 1)
		rejected := openStream(t, old, peer, 3)
		var f wire.Framer
		sendFrames(t, peer, f.SerializeGoAway(wire.NewGoAwayIR(1, decoder.NoError, "drain")))
		if _, err := rejected.ReadResponse(context.Background()); err != base.ERR_HTTP2_SERVER_REFUSED_STREAM {
			t.Fatal(err)
		}
		if pool.FindAvailableSession(key) != nil || len(pool.getCurrentSessions()) != 1 {
			t.Fatal("GOAWAY left a usable alias or closed a live session")
		}

		client, nextPeer := net.Pipe()
		var next *spdySession
		var err error
		pool.runner.Call(func() {
			next, err = pool.CreateAvailableSessionFromSocket(key, &testutil.SSLClientSocket{Runner: pool.runner, Conn: client})
		})
		if err != nil {
			t.Fatal(err)
		}
		if next == old || next != pool.FindAvailableSession(key) || len(pool.getCurrentSessions()) != 2 {
			t.Fatal("replacement failed to coexist with draining session")
		}
		if shutdown {
			pool.runner.Call(pool.Close)
			if pool.FindAvailableSession(key) != nil || old.CanOpenStream() || next.CanOpenStream() {
				t.Fatal("pool shutdown missed a session")
			}
		} else {
			sendFrames(t, peer, f.SerializeUnknown(wire.NewUnknownIR(1, decoder.Headers, 4, []byte{0x88})),
				f.SerializeData(&wire.DataIR{StreamID: 1, Data: []byte("done"), Fin: true}))
			readResponse(t, first, 200)
			// Read the final acknowledgement and EOF. The writer removes the
			// old session before closing the transport, even with a live handle.
			checkFrame(t, peer, "000000000100000001")
			if n, err := peer.Read(make([]byte, 1)); n != 0 || err != io.EOF {
				t.Fatalf("old connection still open: %d %v", n, err)
			}
			if b, err := io.ReadAll(first); err != nil || string(b) != "done" {
				t.Fatalf("response lost during GOAWAY: %q %v", b, err)
			}
			if pool.FindAvailableSession(key) != next || len(pool.getCurrentSessions()) != 1 {
				t.Fatal("old writer removed replacement or retained old session")
			}
			pool.runner.Call(pool.Close)
		}
		_ = first.Close()
		_ = rejected.Close()
		_ = nextPeer.Close()
	}
}
