package http

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// The two job states are consecutive on Chromium's network sequence.
// A Go idle sweep must not drain a pooled connection in between them.
func TestIdleSweepAfterSessionLookup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	p := newTestNetwork(testChain(base.SchemeHTTPS, 443), &jobTransport{})
	defer p.Close()
	params := p.createProxyParams(base.HostPortPair{Host: "target.test", Port: 443}, 0, p.networkAnonymizationKey)
	job := newHTTPProxyConnectJob(p.NetworkSession, params, nil)
	job.Context = ctx
	defer job.ResetTimer(0)
	client, peer := net.Pipe()
	defer peer.Close()
	var entry spdy.Session
	var err error
	p.Runner.Call(func() {
		entry, err = p.SpdySessionPool.CreateAvailableSessionFromSocket(job.createSpdySessionKey(), &testutil.SSLClientSocket{Conn: client, Runner: p.Runner})
	})
	if err != nil {
		t.Fatal(err)
	}
	p.Runner.Call(func() {
		if err = job.doTransportConnect(); err != nil || job.nextState != jobSpdyProxyCreateStream || job.spdyStreamRequest != nil {
			t.Errorf("lookup %v", err)
			return
		}
		p.Runner.PostTask(p.CloseIdleConnections)
		err = job.doSpdyProxyCreateStream()
	})
	p.Runner.Call(func() {
		if p.SpdySessionPool.FindAvailableSession(job.createSpdySessionKey()) != entry {
			t.Error("idle sweep removed the session with a created stream")
		}
	})
	if err != nil || job.spdyStreamRequest == nil {
		t.Fatalf("stream creation: %v", err)
	}
	p.Runner.Call(func() { _ = job.spdyStreamRequest.ReleaseStream().Close() })
}

func TestSessionKeyIncludesProxyAndChain(t *testing.T) {
	p := newTestNetwork(testChain(base.SchemeHTTPS, 8443), nil)
	defer p.Close()
	h2 := p.SpdySessionPool
	k := http2.SessionKey{HostPortPair: p.Chain.Last().HostPortPair(), ProxyChain: base.DirectProxyChain(), NetworkAnonymizationKey: p.networkAnonymizationKey}
	client, peer := net.Pipe()
	defer peer.Close()
	p.Runner.Call(func() {
		if _, err := h2.CreateAvailableSessionFromSocket(k, &testutil.SSLClientSocket{Conn: client, Runner: p.Runner}); err != nil {
			t.Error(err)
		}
		k.HostPortPair.Port++
		if got := h2.FindAvailableSession(k); got != nil {
			t.Error("HTTP/2 session reused across ports")
		}
		k.HostPortPair.Port--
		k.NetworkAnonymizationKey = base.CreateTransient()
		if got := h2.FindAvailableSession(k); got != nil {
			t.Error("HTTP/2 session reused across keys")
		}
	})
}
