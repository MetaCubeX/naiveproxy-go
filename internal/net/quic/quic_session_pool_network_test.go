package quic

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

type localSocket struct {
	net.Conn
	local net.Addr
}

func (c localSocket) LocalAddr() net.Addr { return c.local }

type literalEndpoint string

func (literalEndpoint) Network() string  { return "udp" }
func (a literalEndpoint) String() string { return string(a) }

func TestNaiveProxyMaxPacketSize(t *testing.T) {
	p := testSessionPool(t)
	key := testSessionAliasKey(443)
	for _, tc := range []struct {
		local net.Addr
		want  int
	}{
		{&net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443}, 1250},
		{&net.UDPAddr{IP: net.ParseIP("::1"), Port: 443}, 1230},
		{&net.UDPAddr{IP: net.ParseIP("::ffff:192.0.2.1"), Port: 443}, 1250},
		{literalEndpoint("[::ffff:192.0.2.1]:443"), 1230},
	} {
		client, peer := net.Pipe()
		t.Cleanup(func() { _ = peer.Close() })
		p.Runner.Call(func() {
			s, err := p.createSessionHelper(key, cert.VerifyDisableNetworkFetches, false, socket.ServiceEndpoint{}, localSocket{client, tc.local})
			if err != nil {
				t.Error(err)
			} else if got := s.MaxPacketLength(); got != tc.want {
				t.Errorf("address %s: max packet length = %d, want %d", tc.local, got, tc.want)
			}
		})
	}
}

func TestServerNetworkStats(t *testing.T) {
	for _, tc := range []struct {
		srtt, initial time.Duration
	}{
		{0, 100 * time.Millisecond}, {7 * time.Microsecond, 10 * time.Millisecond},
		{129 * time.Millisecond, 129 * time.Millisecond}, {3 * time.Second, time.Second},
	} {
		p, key := testSessionPool(t), testSessionAliasKey(443)
		p.httpServerProperties.SetServerNetworkStats(key.Destination, key.SessionKey.NetworkAnonymizationKey, serverproperties.ServerNetworkStats{SRTT: tc.srtt})
		s := registerSession(t, p, key)
		p.Runner.Call(func() {
			if got := s.GetStats().SRTTUS; got != tc.initial.Microseconds() {
				t.Errorf("cached SRTT %s: initial RTT %d us, want %s", tc.srtt, got, tc.initial)
			}
			p.markAllActiveSessionsGoingAway()
			if got := p.getServerNetworkStatsSmoothedRTT(key.SessionKey); got != tc.srtt {
				t.Errorf("inactive session changed cached RTT to %s", got)
			}
		})
		_ = s.Close()
		if p.getServerNetworkStatsSmoothedRTT(key.SessionKey) != 0 || p.wasQuicRecentlyBroken(key.SessionKey) {
			t.Fatal("inactive handshake failure retained RTT or marked the service broken")
		}
	}
}

func TestSessionPoolRandomGenerator(t *testing.T) {
	p, other := testSessionPool(t), testSessionPool(t)
	registerSession(t, p, testSessionAliasKey(443))
	first := p.randomGenerator
	registerSession(t, p, testSessionAliasKey(443))
	registerSession(t, other, testSessionAliasKey(443))
	if first == nil || p.randomGenerator != first || other.randomGenerator == nil || other.randomGenerator == first {
		t.Fatal("random generator must belong to one network sequence")
	}

	// Registration draws only the connection ID. The parameter shuffle
	// does not run until CryptoConnect.
	source := strings.NewReader("firstCIDotherCID")
	p = testSessionPool(t)
	p.randomGenerator = core.NewQuicheRandom(source)
	for i := 1; i >= 0; i-- {
		registerSession(t, p, testSessionAliasKey(443))
		if source.Len() != i*8 {
			t.Fatalf("secure source has %d bytes left, want %d", source.Len(), i*8)
		}
	}
}

func TestSessionPoolSharesNetworkStateAcrossKeys(t *testing.T) {
	p := testSessionPool(t)
	a, b := testSessionAliasKey(443), testSessionAliasKey(443)
	first, pending := registerSession(t, p, a), registerSession(t, p, b)
	if !first.RequireConfirmation || !pending.RequireConfirmation {
		t.Fatal("new pool allowed early activation")
	}
	p.Runner.Call(first.OnCryptoHandshakeComplete)
	if !pending.RequireConfirmation || registerSession(t, p, b).RequireConfirmation || !registerSession(t, testSessionPool(t), a).RequireConfirmation {
		t.Fatal("first handshake must affect only future attempts in the same pool")
	}
	active := activateTestSession(t, p, b)
	_ = active.Close()
	if !p.wasQuicRecentlyBroken(b.SessionKey) || p.wasQuicRecentlyBroken(a.SessionKey) {
		t.Fatal("failure crossed network anonymization keys")
	}
	_ = pending.Close()
	if !p.wasQuicRecentlyBroken(b.SessionKey) {
		t.Fatal("inactive failure cleared the previous active failure")
	}
	p.Runner.Call(func() { p.setHasQuicEverWorkedOnCurrentNetwork(false) })
	if !registerSession(t, p, a).RequireConfirmation {
		t.Fatal("new network did not require confirmation")
	}
	p.Runner.Call(func() { p.setHasQuicEverWorkedOnCurrentNetwork(true) })
	if registerSession(t, p, a).RequireConfirmation || !p.wasQuicRecentlyBroken(b.SessionKey) {
		t.Fatal("job completion reset per-key failure state")
	}
}

func TestSessionAttemptConfirmationSnapshot(t *testing.T) {
	client, peer := net.Pipe()
	defer peer.Close()
	p, key := testSessionPool(t), testSessionAliasKey(443)
	p.clientSocketFactory = socket.Network{Dial: func(context.Context, string, netip.AddrPort) (net.Conn, error) { return client, nil }}
	var a *sessionAttempt
	p.Runner.Call(func() {
		p.setHasQuicEverWorkedOnCurrentNetwork(true)
		service := base.HostPortPair{Host: key.Destination.Host, Port: key.Destination.Port}
		p.httpServerProperties.MarkAlternativeServiceRecentlyBroken(service, key.SessionKey.NetworkAnonymizationKey)
		handle := p.createCryptoConfigHandle(newQuicCryptoClientConfigKey(key.SessionKey))
		a = newSessionAttempt(newDirectJob(p, key, handle, cert.VerifyDisableNetworkFetches), socket.ServiceEndpoint{AddrPort: proxyEndpoint}, cert.VerifyDisableNetworkFetches)
		p.httpServerProperties.ConfirmAlternativeService(service, key.SessionKey.NetworkAnonymizationKey)
	})
	defer p.Runner.Call(a.delegate.cryptoConfigHandle.release)
	if err := a.createSession(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !a.session.RequireConfirmation || registerSession(t, p, key).RequireConfirmation {
		t.Fatal("session creation did not preserve the attempt's failure snapshot")
	}
}

func TestPoolGoingAwayKeepsStreamRequests(t *testing.T) {
	p, key := testSessionPool(t), testSessionAliasKey(443)
	s := activateTestSession(t, p, key)
	p.Runner.Call(func() {
		h := s.createHandle()
		if err := h.RequestStream(context.Background(), func(error) { t.Error("rotation completed the pending stream request") }); err != base.ERR_IO_PENDING {
			t.Errorf("expected pending stream, got %v", err)
		}
		p.markAllActiveSessionsGoingAway()
		if p.hasActiveSession(key.SessionKey) || s.GoingAway || s.streamRequests.Len() != 1 || !h.IsConnected() {
			t.Error("clock rotation canceled pending work or kept the alias")
		}
		h.Close()
	})
}

func TestPoolPingTimeoutAfterBlackhole(t *testing.T) {
	for _, tc := range []struct {
		name             string
		code             uint32
		complete, active bool
		reduced, want    time.Duration
	}{
		{"defaults", core.QUICTooManyRTOs, true, false, core.PingTimeout, core.PingTimeout},
		{"retransmissions", core.QUICTooManyRTOs, true, false, 4 * time.Second, 4 * time.Second},
		{"active-idle", core.QUICNetworkIdleTimeout, true, true, 3 * time.Second, 3 * time.Second},
		{"inactive-idle", core.QUICNetworkIdleTimeout, true, false, 3 * time.Second, core.PingTimeout},
		{"unconfirmed", core.QUICTooManyRTOs, false, true, 3 * time.Second, core.PingTimeout},
		{"longer", core.QUICTooManyRTOs, true, true, time.Minute, core.PingTimeout},
		{"other-close", core.QUICConnectionCancelled, true, true, time.Second, core.PingTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var s *Session
			if tc.complete {
				s = startPeer(t, "accept").dial(t)
			} else {
				s = registerSession(t, testSessionPool(t), testSessionAliasKey(443))
			}
			p, key := s.sessionPool, s.sessionAliasKey
			p.Runner.Call(func() {
				if p.pingTimeout != core.PingTimeout || p.reducedPingTimeout != core.PingTimeout {
					t.Error("wrong default PING interval")
				}
				p.reducedPingTimeout = tc.reduced
				if tc.active {
					s.createOutgoingReliableStreamImpl(0)
				}
				s.RequestClose(tc.code, "test")
			})
			<-s.Done()
			p.Runner.Call(func() {
				if p.pingTimeout != tc.want {
					t.Errorf("next PING interval %s, want %s", p.pingTimeout, tc.want)
				}
				if tc.complete {
					stats := p.httpServerProperties.GetServerNetworkStats(key.Destination, key.SessionKey.NetworkAnonymizationKey)
					if stats == nil || stats.SRTT <= 0 || stats.BandwidthEstimate == 0 {
						t.Errorf("missing confirmed network stats: %+v", stats)
					}
					if p.getServerNetworkStatsSmoothedRTT(testSessionAliasKey(key.SessionKey.ServerID.Port).SessionKey) != 0 {
						t.Error("stats crossed network anonymization keys")
					}
				}
			})
		})
	}
}
