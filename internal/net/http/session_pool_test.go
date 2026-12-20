package http

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// The two job states are consecutive on Chromium's network sequence.
// A Go idle sweep must not drain a pooled connection in between them.
func TestIdleSweepBetweenLookupAndStream(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	p := newTestNetwork(testChain(base.SchemeHTTPS, 443), &jobTransport{})
	defer p.Close()
	params := p.createProxyParams(base.HostPortPair{Host: "target.test", Port: 443}, 0, p.networkAnonymizationKey)
	job := newHTTPProxyConnectJob(p.NetworkSession, params, nil, nil)
	job.Context = ctx
	defer job.ResetTimer(0)
	client, peer := net.Pipe()
	defer peer.Close()
	entry, err := p.SpdySessionPool.CreateAvailableSessionFromSocket(job.createSpdySessionKey(), &testutil.SSLClientSocket{Conn: client})
	if err != nil {
		t.Fatal(err)
	}
	if err = job.doTransportConnect(); err != nil || job.nextState != jobSpdyProxyCreateStream || job.spdyStreamRequest == nil {
		t.Fatalf("lookup %v", err)
	}
	p.CloseIdleConnections()
	if p.SpdySessionPool.FindAvailableSession(job.createSpdySessionKey()) != entry {
		t.Fatal("idle sweep removed the reserved session")
	}
	if err := job.doSpdyProxyCreateStream(); err != nil {
		t.Fatalf("session drained between consecutive states: %v", err)
	}
	_ = job.spdyStreamRequest.ReleaseStream().Close()
}

func TestSessionKeyIncludesProxyAndChain(t *testing.T) {
	p := newTestNetwork(testChain(base.SchemeHTTPS, 8443), nil)
	defer p.Close()
	h2 := p.SpdySessionPool
	k := http2.SessionKey{HostPortPair: p.Chain.Last().HostPortPair(), ProxyChain: base.DirectProxyChain(), NetworkAnonymizationKey: p.networkAnonymizationKey}
	client, peer := net.Pipe()
	defer peer.Close()
	if _, err := h2.CreateAvailableSessionFromSocket(k, &testutil.SSLClientSocket{Conn: client}); err != nil {
		t.Fatal(err)
	}
	k.HostPortPair.Port++
	if got := h2.FindAvailableSession(k); got != nil {
		t.Fatal("HTTP/2 session reused across ports")
	}
	k.HostPortPair.Port--
	k.NetworkAnonymizationKey = base.CreateTransient()
	if got := h2.FindAvailableSession(k); got != nil {
		t.Fatal("HTTP/2 session reused across keys")
	}
}
