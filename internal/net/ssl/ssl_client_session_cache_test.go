package ssl

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core"
)

func TestSNIAndVerifyPolicy(t *testing.T) {
	c := NewClientContext(NewNaiveConfigService(), nil)
	for _, tc := range []struct {
		host      string
		tcp, quic bool
	}{
		{"proxy.example", true, true}, {"localhost", true, true}, {"Proxy.example.", true, true},
		{"-label.example", true, true}, {"a._bad", true, false}, {"a..example", true, false},
		{strings.Repeat("a", 64) + ".example", true, true},
		{"127.0.0.1", false, false}, {"0x7f.0.0.1", false, false}, {"::1", false, false},
	} {
		tcp := c.tlsConfig(nil, tc.host, 443, false)
		h := new(core.TLSClientHandshaker)
		quicConfig := c.NewQUICCryptoConfig(map[string]struct{}{tc.host: {}}).ForServer(tc.host, 443)
		quic, _, err := initQUICHandshake(h, quicConfig, []byte{4, 2, 0x40, 64}, new(quicRecording))
		if err != nil {
			t.Fatal(err)
		}
		if (tcp.tls.ServerName() != "") != tc.tcp || (h.ServerName() != "") != tc.quic {
			t.Errorf("host %q TCP SNI %q QUIC SNI %q", tc.host, tcp.tls.ServerName(), h.ServerName())
		}
		if !clientSSLContext.ReverifyOnResume || !quicConfig.TLS.ReverifyOnResume || tcp.tls.EnableEarlyData || !h.EnableEarlyData || !tcp.tls.EnableFalseStart || h.EnableFalseStart {
			t.Fatal("wrong resumption policy")
		}
		for _, cfg := range []*bssl.Config{tcp.Config, quic} {
			if cfg.VerifyPeer == nil || cfg.VerifyPeer(context.Background(), [][]byte{{1}}, nil, nil) == nil {
				t.Fatal("missing verifier should fail closed")
			}
		}
		h.Close()
	}
	for _, id := range []uint16{0x002f, 0x0035, 0x009c, 0x009d, 0xc013, 0xc014, 0xdead} {
		if IsTLSCipherSuiteAllowedByHTTP2(id) {
			t.Fatalf("HTTP/2 accepted 0x%04x", id)
		}
	}
}

type peerWithAddr struct {
	net.Conn
	addr net.Addr
}

func (p peerWithAddr) RemoteAddr() net.Addr { return p.addr }

type testAddr string

func (a testAddr) Network() string { return "tcp" }
func (a testAddr) String() string  { return string(a) }
func TestSessionPeerIP(t *testing.T) {
	for _, tc := range []struct {
		addr net.Addr
		ip   string
	}{
		{nil, ""}, {testAddr("bad:address:port"), ""}, {testAddr("proxy.example:443"), ""},
		{testAddr("123.4.5.6:443"), "123.4.5.6"}, {testAddr("[2001:db8::1]:443"), "2001:db8::1"},
		{&net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}, "192.0.2.1"},
	} {
		if got := peerIP(peerWithAddr{addr: tc.addr}); got != tc.ip {
			t.Fatalf("addr %v got %q want %q", tc.addr, got, tc.ip)
		}
	}
}

func testCacheKey(i int) sessionKey {
	return sessionKey{server: netbase.HostPortPair{Host: fmt.Sprintf("proxy%d.example", i), Port: 443}}
}

func TestSessionCacheLRUAndGeneration(t *testing.T) {
	c := newClientSessionCache()
	// A zero Session has expired and is sufficient to exercise eviction,
	// generations, and sweeps without exporting a synthetic ticket constructor.
	s := new(bssl.Session)
	for i := 0; i < maxEntries; i++ {
		c.insert(0, testCacheKey(i), s)
	}
	c.insert(0, testCacheKey(0), s)
	c.insert(0, testCacheKey(maxEntries), s)
	if c.cache.Size() != maxEntries || c.cache.Peek(testCacheKey(0)) == nil || c.cache.Peek(testCacheKey(1)) != nil {
		t.Fatal("LRU order")
	}
	if got, _ := c.lookup(testCacheKey(0)); got != nil || c.cache.Size() != maxEntries-1 {
		t.Fatal("expired session retained")
	}
	for i := 1; i < expirationCheckCount; i++ {
		c.lookup(testCacheKey(-1))
	}
	if !c.cache.Empty() {
		t.Fatal("missed expiry sweep")
	}
	c.insert(0, testCacheKey(1), s)
	_, generation := c.lookup(testCacheKey(-1))
	c.flush()
	c.insert(generation, testCacheKey(2), s)
	if !c.cache.Empty() {
		t.Fatal("accepted stale session after flush")
	}
	_, generation = c.lookup(testCacheKey(-1))
	c.insert(generation, testCacheKey(3), s)
	if c.cache.Size() != 1 {
		t.Fatal("rejected current generation")
	}
}

func TestSessionCacheDisabled(t *testing.T) {
	c := &clientSessionCache{cache: base.NewLRUCache[sessionKey, sessionEntry](0)}
	key := testCacheKey(1)
	c.insert(0, key, new(bssl.Session))
	if !c.cache.Empty() {
		t.Fatal("put into a zero-capacity cache")
	}
}

func TestSessionCacheTicketOrderReference(t *testing.T) {
	referenceDir(t)
	keys := generateCertificate(t, false)
	server := launchServer(t, keys, serverSetup{13, bssl.GroupX25519, "0x1301", "h2", "-", 1})
	client := testClientContext(t, keys.roots)
	c := client.cache
	c.insert(0, testCacheKey(0), new(bssl.Session))
	raw := server.dial(t)
	cfg := client.tlsConfig(raw, "proxy.example", 443, false)
	var tickets []*bssl.Session
	insert := cfg.onSession
	cfg.onSession = func(ticket *bssl.Session) {
		tickets = append(tickets, ticket)
		insert(ticket)
	}
	conn := cfg.Conn
	if err := conn.connectAndWait(context.Background()); err != nil {
		t.Fatal(err)
	}
	readAndCloseServerState(t, conn)
	if err := server.cmd.Wait(); err != nil {
		t.Fatal(err)
	}
	if len(tickets) != 2 || tickets[0] == tickets[1] {
		t.Fatal("expected two different single-use tickets")
	}

	// Sweep expired entries on both sides of the live pair, then
	// consume the two tickets in reverse order of receipt.
	key := cfg.getSessionCacheKey("")
	c.insert(0, testCacheKey(1), new(bssl.Session))
	c.flushExpiredSessions()
	if c.cache.Size() != 1 || c.cache.Begin().Key != key {
		t.Fatal("expiry sweep did not preserve the live pair")
	}
	c.insert(0, testCacheKey(2), new(bssl.Session))
	if got, _ := c.lookup(key); got != tickets[1] || c.cache.Begin().Key != key {
		t.Fatal("lookup did not promote the key and pop its newest ticket")
	}
	if got, _ := c.lookup(key); got != tickets[0] || c.cache.Peek(key) != nil {
		t.Fatal("final ticket did not erase the key")
	}
}

func TestSessionCacheAcrossPartitions(t *testing.T) {
	root := NewClientContext(NewNaiveConfigService(), nil)
	server := netbase.HostPortPair{Host: "proxy.example", Port: 443}
	bind := func(key netbase.NetworkAnonymizationKey) *Conn {
		cfg := root.testSocketConfig(false)
		cfg.NetworkAnonymizationKey = key
		return newSSLClientSocket(root, nil, server, cfg)
	}
	a, b := bind(netbase.CreateTransient()), bind(netbase.CreateTransient())
	first, second := a.getSessionCacheKey(""), b.getSessionCacheKey("")
	if a.context != b.context || a.context.cache != b.context.cache ||
		first == second || first == a.getSessionCacheKey("192.0.2.1") ||
		first != bind(first.networkAnonymizationKey).getSessionCacheKey("") ||
		first == bind(netbase.NetworkAnonymizationKey{}).getSessionCacheKey("") {
		t.Fatal("wrong session cache key")
	}
	owner := root.NewQUICCryptoConfig(map[string]struct{}{server.Host: {}})
	qa := owner.ForServer(server.Host, int(server.Port))
	qb := root.NewQUICCryptoConfig(map[string]struct{}{server.Host: {}}).ForServer(server.Host, int(server.Port))
	if qa.SessionCache == qb.SessionCache || qa.SessionCache != owner.ForServer(server.Host, int(server.Port)).SessionCache {
		t.Fatal("QUIC sessions must stay with one client")
	}

	// A second insertion refreshes the first partition. The next partition
	// must evict the least recently used key from the same 1024-entry LRU.
	expired := new(bssl.Session)
	insert := func(conn *Conn) {
		conn.context.cache.insert(0, conn.getSessionCacheKey(""), expired)
	}
	insert(a)
	insert(b)
	for i := 2; i < maxEntries; i++ {
		insert(bind(netbase.CreateTransient()))
	}
	insert(a)
	insert(bind(netbase.CreateTransient()))
	cache := root.cache
	if cache.cache.Size() != maxEntries || cache.cache.Peek(first) == nil || cache.cache.Peek(second) != nil {
		t.Fatal("TCP session limit or recency was partitioned")
	}

	// Cache misses in different partitions contribute to one sweep counter.
	for i := 0; i < expirationCheckCount-1; i++ {
		if _, err := bind(netbase.CreateTransient()).init(context.Background(), clientSSLContext); err != nil {
			t.Fatal(err)
		}
	}
	if cache.cache.Size() != maxEntries || cache.lookupsSinceFlush != expirationCheckCount-1 {
		t.Fatal("did not count cache misses across partitions")
	}
	if _, err := b.init(context.Background(), clientSSLContext); err != nil {
		t.Fatal(err)
	}
	if !cache.cache.Empty() || cache.lookupsSinceFlush != 0 {
		t.Fatal("partition lookup did not sweep expired sessions")
	}
	b.context.cache.flush()
	insert(a)
	if !cache.cache.Empty() {
		t.Fatal("flush accepted a stale callback from another partition")
	}
}

func TestConcurrentCaches(t *testing.T) {
	client := NewClientContext(NewNaiveConfigService(), nil)
	owner := client.NewQUICCryptoConfig(nil)
	params, err := core.ParseTransportParameters([]byte{4, 1, 1}, true)
	if err != nil {
		t.Fatal(err)
	}
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			s := new(bssl.Session)
			for i := 0; i < 200; i++ {
				k := testCacheKey(i % 9)
				_, g := client.cache.lookup(k)
				client.cache.insert(g, k, s)
				cfg := owner.ForServer(k.server.Host, int(k.server.Port))
				cfg.SessionCache.Lookup(cfg.ServerID, uint64(time.Now().Unix()))
				cfg.SessionCache.Insert(cfg.ServerID, s, params, nil)
				cfg.SessionCache.OnNewTokenReceived(cfg.ServerID, []byte{9})
				cfg.SessionCache.ClearEarlyData(cfg.ServerID)
				if i%8 == 0 {
					client.cache.flush()
				}
			}
		}()
	}
	group.Wait()
}

func TestConfigureCertificateCompressionPreservesOtherAlgorithms(t *testing.T) {
	cfg := &bssl.Context{CertCompression: []bssl.CertCompression{{ID: 99}}}
	configureCertificateCompression(cfg)
	configureCertificateCompression(cfg)
	if len(cfg.CertCompression) != 2 || cfg.CertCompression[0].ID != 99 || cfg.CertCompression[1].ID != bssl.CertCompressionBrotli || cfg.CertCompression[1].Decompress == nil {
		t.Fatal("certificate compression algorithm replaced or duplicated")
	}
}

func TestQUICCryptoDefaultsArePerPartition(t *testing.T) {
	c := NewClientContext(NewNaiveConfigService(), nil)
	initial := c.SelectAllTrustAnchorIDs()
	owner := c.NewQUICCryptoConfig(nil)
	first := owner.ForServer("proxy.example", 443)
	if owner == nil || len(first.TLS.CertCompression) == 0 || len(first.SSLConfig.TrustAnchorIDs) == 0 {
		t.Fatal("incomplete QUIC defaults")
	}
	if first.TLS.VerifyPeer != nil || first.VerifyPeerAsync == nil {
		t.Fatal("proof verification must be bound by the QUIC handshaker")
	}
	first.PreferredGroups[0] = 0
	first.ClientKeyShares[0] = 0
	first.SSLConfig.TrustAnchorIDs[0] ^= 1
	first.ServerID.Host = "changed.example"
	second := owner.ForServer("other.example", 8443)
	if owner.config.SessionCache != first.SessionCache || first.SessionCache != second.SessionCache || first.TLS != second.TLS || second.TLS != owner.config.TLS ||
		second.PreferredGroups[0] != bssl.GroupX25519MLKEM768 || second.ClientKeyShares[0] != bssl.GroupX25519MLKEM768 ||
		second.TLS.CertCompression[0].ID != bssl.CertCompressionBrotli || second.ServerID.Host != "other.example" ||
		!bytes.Equal(second.SSLConfig.TrustAnchorIDs, initial) {
		t.Fatal("handshake state leaked into the QUIC crypto config")
	}
	other := c.NewQUICCryptoConfig(nil)
	next := other.ForServer("proxy.example", 443)
	if other == owner || first.TLS == next.TLS || first.SessionCache == next.SessionCache || other.client.cache != c.cache {
		t.Fatal("wrong lifetime for QUIC and TCP session caches")
	}
}

func BenchmarkQUICClientInit(b *testing.B) {
	owner := NewClientContext(NewNaiveConfigService(), nil).NewQUICCryptoConfig(nil)
	params := []byte{4, 2, 0x40, 64}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h := new(core.TLSClientHandshaker)
		cfg := owner.ForServer("proxy.example", 443)
		if _, _, err := initQUICHandshake(h, cfg, params, new(quicRecording)); err != nil {
			b.Fatal(err)
		}
		h.Close()
	}
}

func TestConcurrentSSLContextFlights(t *testing.T) {
	client := NewClientContext(NewNaiveConfigService(), nil)
	owner := client.NewQUICCryptoConfig(nil)
	originalAnchors := client.SelectAllTrustAnchorIDs()
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("host-%d.example", i)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			tcp := client.tlsConfig(nil, name, 443, false)
			wire := new(helloSocket)
			tcp.tls.SetBIO(ctx, wire)
			tcp.tls.SetConnectState()
			defer tcp.tls.Abort()
			if err := tcp.tls.Handshake(); err != io.ErrUnexpectedEOF {
				t.Fatalf("first TCP flight: %v", err)
			}

			cfg := owner.ForServer(name, 443)
			h := new(core.TLSClientHandshaker)
			rec := new(quicRecording)
			quic, _, err := initQUICHandshake(h, cfg, []byte{4, 2, 0x40, 64}, rec)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			if err := h.Start(ctx); err != nil {
				t.Fatal(err)
			}
			if tcp.tls.ServerName() != name || h.ServerName() != name ||
				!bytes.Contains(wire.output.Bytes(), []byte(name)) ||
				!bytes.Contains(rec.flight[bssl.EncryptionInitial], []byte(name)) {
				t.Fatal("ClientHello sent another connection's SNI")
			}
			for _, options := range []*bssl.Config{tcp.Config, quic} {
				if options.Groups[0] != bssl.GroupX25519MLKEM768 ||
					!bytes.Equal(options.RequestedTrustAnchors, originalAnchors) {
					t.Fatal("connection changed shared handshake defaults")
				}
				options.Groups[0] = 0
				options.KeyShares[0] = 0
				options.RequestedTrustAnchors[0] ^= 1
			}
			if cfg.TLS != owner.config.TLS || cfg.TLS.VerifyPeer != nil ||
				cfg.TLS.ClientCertRequested != nil || clientSSLContext.VerifyPeer != nil ||
				!bytes.Equal(client.SelectAllTrustAnchorIDs(), originalAnchors) {
				t.Fatal("private callbacks or trust anchors leaked into shared state")
			}
		})
	}
}
