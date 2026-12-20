package naive

import (
	"context"
	"encoding/binary"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
)

func resourceTrace(s string) []string {
	ctx := context.Background()
	origin := new(testOrigin)
	d := newProxyDelegate(nil, []paddingType{paddingVariant1, paddingNone})
	rng := sequenceReader(binary.LittleEndian.Uint64([]byte(s)))
	d.entropy = &rng
	session := http.NewNetworkSession(normalSocketPoolLimits(), http.NetworkSessionContext{Chain: testProxyChain(base.SchemeHTTPS), ProxyDelegate: d, ClientSocketFactory: origin})
	session.SpdySessionPool = origin
	defer session.Close()
	g := newPreambleGetter(ctx, session, base.CreateTransient(), d)
	defer g.close()
	// DoReadComplete is reached after the root request has obtained a
	// multiplexed session. Finish one empty root to establish that session.
	if err := g.submit(ctx, 0, true); err != nil {
		panic(err)
	}
	req := g.requests[0]
	stride := int(s[8]) + 1
	s = s[9:]
	for len(s) != 0 {
		n := stride
		if n > len(s) {
			n = len(s)
		}
		req.readBuffer = []byte(s[:n])
		if err := g.doReadComplete(ctx, req, n, nil); err != nil {
			panic(err)
		}
		s = s[n:]
	}
	req.readBuffer = nil
	count := len(g.requests) - 1
	for i := 0; i < 5; i++ {
		g.startOne(ctx)
	}
	ext := map[string]string{}
	for _, req := range g.requests {
		ext[req.path] = req.ext
	}
	var trace strings.Builder
	for i, req := range origin.log()[1:] {
		path := headerblock.Get(req.Headers, ":path")
		if i < count {
			trace.WriteByte('+')
		} else {
			trace.WriteByte('*')
		}
		trace.WriteString(strconv.Itoa(len(path)) + ":" + path + "," + ext[path])
	}
	return []string{trace.String()}
}

type failFirstHandshake struct {
	*testOrigin
	seen         sync.Map
	failPreamble atomic.Bool
}

func (t *failFirstHandshake) ConnectSSL(ctx context.Context, state *socket.ConnectState, client *ssl.ClientContext, params socket.SSLSocketParams) (ssl.ClientSocket, error) {
	if _, seen := t.seen.LoadOrStore(params.NetworkAnonymizationKey, struct{}{}); !seen && t.failPreamble.Load() {
		return nil, base.ERR_FAILED
	}
	return t.testOrigin.ConnectSSL(ctx, state, client, params)
}

func rotationTrace(s string) []string {
	ctx := context.Background()
	origin := new(testOrigin)
	scheme := "http"
	if s[1]&0x7f != 0 {
		scheme = "https"
	}
	// Only a new HTTPS partition takes DoPreambleComplete. Match its
	// injected result in the C++ trace, including the failure path.
	transport := &failFirstHandshake{testOrigin: origin}
	seconds := func(pos int) int { return int(s[pos])*256 + int(s[pos+1]) }
	p := NewProxy(mustParseOptions(Options{
		IdleTimeout: seconds(2), TunnelTimeout: seconds(4),
		Proxy: scheme + "://proxy.test:8443", InsecureConcurrency: int(s[0]),
	}), http.NetworkSessionContext{ClientSocketFactory: transport})
	origin.attach(p)
	defer p.Close()
	var instant atomic.Int64
	instant.Store(1000000000)
	if s[1]&0x80 != 0 {
		instant.Store(1000)
	}
	p.nullTicks = time.UnixMilli(0)
	p.now = func() time.Time { return time.UnixMilli(instant.Load()) }
	var all []*connection
	var trace strings.Builder
	for pos := 6; pos < len(s); pos += 4 {
		ms := int64(s[pos])*256 + int64(s[pos+1])
		if ms&0x8000 != 0 {
			ms &= 0x7fff
		} else {
			ms *= 1000
		}
		instant.Add(ms)
		flags := s[pos+2]
		if flags&1 != 0 {
			index := int(p.nextID) % p.concurrency
			var prev *preambleGetter
			if t := p.tunnels[index]; t != nil {
				prev = t.urlGetter
			}
			transport.failPreamble.Store(flags&2 != 0)
			ready := make(chan error, 1)
			conn, err := p.doLoop(ctx, func() {}, target, func(rv error) { ready <- rv })
			if err == base.ERR_IO_PENDING {
				err = <-ready
			}
			if err != nil {
				if conn != nil {
					_ = conn.disconnect(err)
				}
				panic(err)
			}
			tunnel := p.tunnels[index]
			switch {
			case tunnel.urlGetter == nil:
				trace.WriteByte('C')
			case tunnel.urlGetter != prev:
				trace.WriteByte('P')
			default:
				trace.WriteByte('S')
			}
			if flags&4 != 0 {
				conn.setLastWriteTime(serverSide, p.now())
			}
			p.mu.Lock()
			// Model Run without starting socket I/O on this synthetic timeline.
			conn.runCallback = p.onRunComplete
			conn.connectCancel = nil
			p.mu.Unlock()
			all = append(all, conn)
		}
		if flags&8 != 0 && len(all) > 0 {
			all[int(s[pos+3])%len(all)].setLastWriteTime(serverSide, p.now())
		}
		if flags&16 != 0 {
			p.cleanUpIdleConnections(p.now())
		}
		trace.WriteByte('[')
		p.mu.Lock()
		for i, c := range all {
			if p.connectionByID[c.id] == c {
				trace.WriteString(strconv.Itoa(i) + ",")
			}
		}
		p.mu.Unlock()
		trace.WriteByte(']')
	}
	return []string{trace.String()}
}

func TestPreambleReadAndSelectionReference(t *testing.T) {
	if os.Getenv("NAIVE_CLIENT_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	r := rand.New(rand.NewSource(154))
	pick := func(items ...string) string { return items[r.Intn(len(items))] }
	var inputs []string
	for i := 0; i < 2100; i++ {
		var seed [9]byte
		_, _ = r.Read(seed[:])
		if i < 256 {
			seed[8] = byte(i)
		}
		var b strings.Builder
		b.WriteString("X" + string(seed[:]))
		for j := r.Intn(12) + 1; j > 0; j-- {
			b.WriteString(pick("<link href=", "<img src=", "<script src=", "<IMG SRC=", "<link disabled HREF = ", "<link href="))
			quote := pick("'", "\"", "")
			b.WriteString(quote)
			b.WriteString(pick("", "/", "/a/../", "../", "//proxy.test/", "//proxy.test:8443/", "https://p:8443/", "http://PROXY.Test:8443/", "https://proxy.test:8443/", "https://user:p@proxy.test:8443/", "file:///", "//proxy.test:443/", "/xy\\"))
			b.WriteString(pick("a", "a", "b", "f.o", "@.", "%", "é", "d /e", "a%2fb", "") + "." + pick("css", "js", "js", "png", "gif", "jpg", "jpeg", "webp", "bmp", "avif", "jxl", "JS", "exe", "ico", "css"))
			b.WriteString(pick("", "?x=1#y", "#section", "?", ";ver=2", "/", "#?x", "?a= a", ""))
			b.WriteString(quote + ">")
		}
		inputs = append(inputs, b.String())
	}
	peer.Compare(t, "NAIVE_CLIENT_REFERENCE", inputs, func(s string) []string { return resourceTrace(s[1:]) })
}
func TestRotationReference(t *testing.T) {
	if os.Getenv("NAIVE_CLIENT_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	r := rand.New(rand.NewSource(1843))
	var inputs []string
	steps := []int{0, 1, 2, 59, 60, 61, 599, 600, 601, 1200, 1799, 1800, 1801, 3600}
	for i := 0; i < 2200; i++ {
		b := []byte{'A', byte(r.Intn(6) + 1), byte(i % 3)}
		idle, tunnel := 600, 1800
		if i >= 1100 {
			values := [...]int{1, 2, 7, 19, 20, 59, 60, 61, 300, 600, 601, 1800, 65535}
			idle, tunnel = values[r.Intn(len(values))], values[r.Intn(len(values))]
		}
		b = binary.BigEndian.AppendUint16(b, uint16(idle))
		b = binary.BigEndian.AppendUint16(b, uint16(tunnel))
		for j := 0; j < 20; j++ {
			dt := steps[r.Intn(len(steps))]
			if i >= 1100 && r.Intn(2) == 1 {
				dt = 0x8000 | (idle*100+r.Intn(3)-1)&0x7fff
			}
			flags := byte(r.Intn(32))
			if j == 0 {
				flags |= 1
			}
			b = append(b, byte(dt>>8), byte(dt), flags, byte(r.Intn(256)))
		}
		inputs = append(inputs, string(b))
		if i%10 == 0 {
			b[2] |= 0x80 // Repeat on a clock only one second past its origin.
			inputs = append(inputs, string(b))
		}
	}
	peer.Compare(t, "NAIVE_CLIENT_REFERENCE", inputs, func(s string) []string { return rotationTrace(s[1:]) })
}
