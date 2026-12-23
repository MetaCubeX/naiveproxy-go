package ssl

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

func TestSNIAndVerifyPolicy(t *testing.T) {
	c := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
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
		quicConfig := c.testQUICConfig(map[string]struct{}{tc.host: {}})
		h, quic, _ := initQUICHandshake(t, quicConfig, tc.host, GetQUICSSLConfig(c.sslConfigService, c.getEchMode(tc.host), nil), new(quicRecording))
		if (tcp.ssl.ServerName() != "") != tc.tcp || (h.SSL.ServerName() != "") != tc.quic {
			t.Errorf("host %q TCP SNI %q QUIC SNI %q", tc.host, tcp.ssl.ServerName(), h.SSL.ServerName())
		}
		const tcpModes = bssl.SSL_MODE_CBC_RECORD_SPLITTING | bssl.SSL_MODE_ENABLE_FALSE_START
		if !clientSSLContext.ReverifyOnResume || !quicConfig.TLS.ReverifyOnResume || tcp.ssl.EnableEarlyData || !h.SSL.EnableEarlyData ||
			tcp.ssl.GetMode()&tcpModes != tcpModes || h.SSL.GetMode()&tcpModes != 0 {
			t.Fatal("wrong resumption policy")
		}
		for cfg, conn := range map[*bssl.Config]*bssl.Conn{tcp.Config: tcp.ssl, quic: h.SSL} {
			alert := bssl.SSL_AD_CERTIFICATE_UNKNOWN
			if cfg.CustomVerifyCallback == nil || cfg.CustomVerifyCallback(context.Background(), conn, &alert) == nil {
				t.Fatal("missing verifier should fail closed")
			}
			want := bssl.SSL_AD_CERTIFICATE_UNKNOWN
			if conn == h.SSL {
				want = bssl.SSL_AD_INTERNAL_ERROR
			}
			if alert != want {
				t.Fatalf("no peer chain: alert %d, want %d", alert, want)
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
		{&net.TCPAddr{IP: net.IP{192, 0, 2, 1}, Port: 443}, "192.0.2.1"},
		{&net.TCPAddr{IP: net.ParseIP("2001:db8::1"), Port: 443}, "2001:db8::1"},
		{&net.TCPAddr{IP: net.IP{192, 0, 2}, Port: 443}, ""},
		{&net.TCPAddr{}, ""},
		{(*net.TCPAddr)(nil), ""},
	} {
		if got := peerIP(&netbase.HostStream{Conn: peerWithAddr{addr: tc.addr}}); got != tc.ip {
			t.Fatalf("addr %v got %q want %q", tc.addr, got, tc.ip)
		}
	}
}

func testCacheKey(i int) sessionKey {
	return sessionKey{server: netbase.HostPortPair{Host: fmt.Sprintf("proxy%d.example", i), Port: 443}}
}

func TestSessionCacheLRUAndGeneration(t *testing.T) {
	c := NewClientSessionCache()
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
	if got := c.lookup(testCacheKey(0)); got != nil || c.cache.Size() != maxEntries-1 {
		t.Fatal("expired session retained")
	}
	for i := 1; i < expirationCheckCount; i++ {
		c.lookup(testCacheKey(-1))
	}
	if !c.cache.Empty() {
		t.Fatal("missed expiry sweep")
	}
	c.insert(0, testCacheKey(1), s)
	generation := c.generationNumber
	c.flush()
	c.insert(generation, testCacheKey(2), s)
	if !c.cache.Empty() {
		t.Fatal("accepted stale session after flush")
	}
	c.insert(c.generationNumber, testCacheKey(3), s)
	if c.cache.Size() != 1 {
		t.Fatal("rejected current generation")
	}
}

func TestSessionCacheDisabled(t *testing.T) {
	c := &ClientSessionCache{cache: base.NewLRUCache[sessionKey, sessionEntry](0)}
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
	c := client.sslClientSessionCache
	c.insert(0, testCacheKey(0), new(bssl.Session))
	raw := server.dial(t)
	var tickets []*bssl.Session
	cfg := client.observeTestTickets(raw, func(ticket *bssl.Session) {
		tickets = append(tickets, ticket)
	})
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
	if got := c.lookup(key); got != tickets[1] || c.cache.Begin().Key != key {
		t.Fatal("lookup did not promote the key and pop its newest ticket")
	}
	if got := c.lookup(key); got != tickets[0] || c.cache.Peek(key) != nil {
		t.Fatal("final ticket did not erase the key")
	}
}

func TestSessionCacheAcrossPartitions(t *testing.T) {
	cache := NewClientSessionCache()
	root := NewClientContext(NewNaiveConfigService(), nil, cache)
	server := netbase.HostPortPair{Host: "proxy.example", Port: 443}
	bind := func(key netbase.NetworkAnonymizationKey) *Conn {
		cfg := root.testSocketConfig(false)
		cfg.NetworkAnonymizationKey = key
		return newSSLClientSocket(root, nil, server, cfg)
	}
	a, b := bind(netbase.CreateTransient()), bind(netbase.CreateTransient())
	first, second := a.getSessionCacheKey(""), b.getSessionCacheKey("")
	if a.context != b.context || a.context.sslClientSessionCache != cache || b.context.sslClientSessionCache != cache ||
		first == second || first == a.getSessionCacheKey("192.0.2.1") ||
		first != bind(first.networkAnonymizationKey).getSessionCacheKey("") ||
		first == bind(netbase.NetworkAnonymizationKey{}).getSessionCacheKey("") {
		t.Fatal("wrong session cache key")
	}
	qa := root.testQUICConfig(map[string]struct{}{server.Host: {}})
	qb := root.testQUICConfig(map[string]struct{}{server.Host: {}})
	if qa.SessionCache == qb.SessionCache || qa.ProofVerifier == qb.ProofVerifier {
		t.Fatal("QUIC sessions must stay with one client")
	}

	// A second insertion refreshes the first partition. The next partition
	// must evict the least recently used key from the same 1024-entry LRU.
	expired := new(bssl.Session)
	insert := func(conn *Conn) {
		conn.context.sslClientSessionCache.insert(conn.initialSessionCacheGenerationNumber, conn.getSessionCacheKey(""), expired)
	}
	insert(a)
	insert(b)
	for i := 2; i < maxEntries; i++ {
		insert(bind(netbase.CreateTransient()))
	}
	insert(a)
	insert(bind(netbase.CreateTransient()))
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
	b.context.sslClientSessionCache.flush()
	insert(a)
	if !cache.cache.Empty() {
		t.Fatal("flush accepted a stale callback from another partition")
	}
	fresh := bind(first.networkAnonymizationKey)
	if _, err := fresh.init(context.Background(), clientSSLContext); err != nil {
		t.Fatal(err)
	}
	insert(fresh)
	if cache.cache.Peek(first) == nil {
		t.Fatal("new socket did not capture the current generation")
	}
}

func TestConfigureCertificateCompressionPreservesOtherAlgorithms(t *testing.T) {
	cfg := &bssl.Context{CertCompression: []bssl.CertCompression{{ID: 99}}}
	ConfigureCertificateCompression(cfg)
	ConfigureCertificateCompression(cfg)
	if len(cfg.CertCompression) != 2 || cfg.CertCompression[0].ID != 99 || cfg.CertCompression[1].ID != bssl.CertCompressionBrotli || cfg.CertCompression[1].Decompress == nil {
		t.Fatal("certificate compression algorithm replaced or duplicated")
	}
}

func TestQUICCryptoDefaultsArePerPartition(t *testing.T) {
	c := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	initial := c.SelectAllTrustAnchorIDs()
	cfg := c.testQUICConfig(nil)
	if cfg == nil || len(cfg.TLS.CertCompression) == 0 || len(initial) == 0 || cfg.TLS.CustomVerifyCallback == nil || cfg.ProofVerifier == nil {
		t.Fatal("incomplete QUIC defaults")
	}
	for _, host := range []string{"proxy.example", "other.example"} {
		h, options, _ := initQUICHandshake(t, cfg, host, GetQUICSSLConfig(c.sslConfigService, c.getEchMode(host), nil), new(quicRecording))
		if h.SSL.ServerName() != host || options.Groups[0] != bssl.GroupX25519MLKEM768 ||
			options.KeyShares[0] != bssl.GroupX25519MLKEM768 || !bytes.Equal(options.RequestedTrustAnchors, initial) {
			t.Fatal("handshake state leaked into the QUIC crypto config")
		}
		options.Groups[0] = 0
		options.KeyShares[0] = 0
		options.RequestedTrustAnchors[0] ^= 1
		h.Close()
	}
	other := c.testQUICConfig(nil)
	if other.TLS == cfg.TLS || other.SessionCache == cfg.SessionCache || other.ProofVerifier == cfg.ProofVerifier {
		t.Fatal("QUIC settings leaked across partitions")
	}
}

func BenchmarkQUICClientInit(b *testing.B) {
	client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
	owner := client.testQUICConfig(nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		h, _, _ := initQUICHandshake(b, owner, "proxy.example", GetQUICSSLConfig(client.sslConfigService, client.getEchMode("proxy.example"), nil), new(quicRecording))
		h.Close()
	}
}

func TestConcurrentSSLContextFlights(t *testing.T) {
	for i := 0; i < 8; i++ {
		name := fmt.Sprintf("host-%d.example", i)
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Clients share the process SSL_CTX but own their ticket caches.
			client := NewClientContext(NewNaiveConfigService(), nil, NewClientSessionCache())
			owner := client.testQUICConfig(nil)
			originalAnchors := client.SelectAllTrustAnchorIDs()
			ctx := context.Background()
			tcp := client.tlsConfig(nil, name, 443, false)
			wire := new(helloSocket)
			tcp.ssl.SetBIO(ctx, wire)
			tcp.ssl.SetConnectState()
			defer tcp.ssl.Abort()
			if err := tcp.ssl.Handshake(); err != io.ErrUnexpectedEOF {
				t.Fatalf("first TCP flight: %v", err)
			}

			rec := new(quicRecording)
			h, quic, _ := initQUICHandshake(t, owner, name, GetQUICSSLConfig(client.sslConfigService, client.getEchMode(name), nil), rec)
			defer h.Close()
			h.AdvanceHandshake()
			if err := rec.session.Err(); err != nil {
				t.Fatal(err)
			}
			if tcp.ssl.ServerName() != name || h.SSL.ServerName() != name ||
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
			if owner.TLS.CustomVerifyCallback == nil ||
				owner.TLS.CertCallback == nil || clientSSLContext.CustomVerifyCallback == nil || getClientSocketFromSSL(tcp.ssl) != tcp.Conn ||
				!bytes.Equal(client.SelectAllTrustAnchorIDs(), originalAnchors) {
				t.Fatal("private callbacks or trust anchors leaked into shared state")
			}
		})
	}
}
