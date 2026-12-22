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
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
)

// The reference records Start calls. Capture them before HTTP/2 schedules
// HEADERS by priority and check the resulting paths separately on the wire.
type preambleTraceDelegate struct {
	*proxyDelegate
	paths []string
}

func (d *preambleTraceDelegate) OnBeforePreambleRequest(chain base.ProxyChain, proxyIndex, preambleIndex int, headers *http.RequestHeaders) {
	d.proxyDelegate.OnBeforePreambleRequest(chain, proxyIndex, preambleIndex, headers)
	path, _ := headers.GetHeader("_path")
	d.paths = append(d.paths, path)
}

func resourceTrace(s string) []string {
	ctx := context.Background()
	origin := new(testOrigin)
	d := &preambleTraceDelegate{proxyDelegate: newProxyDelegate(nil, []paddingType{paddingVariant1, paddingNone})}
	rng := sequenceReader(binary.LittleEndian.Uint64([]byte(s)))
	d.entropy = &rng
	params := http.NewNetworkSessionParams()
	params.SocketPoolLimits = normalSocketPoolLimits()
	session := http.NewNetworkSession(params, http.NetworkSessionContext{Runner: testutil.NewTaskRunner(), Chain: testProxyChain(base.SchemeHTTPS), ProxyDelegate: d, ClientSocketFactory: origin})
	defer session.Close()
	g := newPreambleGetter(ctx, session, base.CreateTransient(), d.proxyDelegate)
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
		g.session.Runner.Call(func() {
			req.readBuffer = []byte(s[:n])
			if err := g.doReadComplete(0, n, nil); err != nil {
				panic(err)
			}
		})
		s = s[n:]
	}
	var count int
	session.Runner.Call(func() {
		req.readBuffer = nil
		count = len(g.requests) - 1
	})
	for i := 0; i < 5; i++ {
		_ = g.submit(ctx, -1, false)
	}
	g.wait()
	ext := map[string]string{}
	session.Runner.Call(func() {
		for _, req := range g.requests {
			ext[req.path] = req.ext
		}
	})
	var trace strings.Builder
	pending := map[string]int{}
	for _, req := range origin.log()[1:] {
		pending[headerblock.Get(req.Headers, ":path")]++
	}
	for i, path := range d.paths[1:] {
		pending[path]--
		if i < count {
			trace.WriteByte('+')
		} else {
			trace.WriteByte('*')
		}
		trace.WriteString(strconv.Itoa(len(path)) + ":" + path + "," + ext[path])
	}
	for path, delta := range pending {
		if delta != 0 {
			panic("HTTP/2 request mismatch for " + path)
		}
	}
	return []string{trace.String()}
}

type failFirstHandshake struct {
	*testOrigin
	seen         sync.Map
	failPreamble atomic.Bool
}

func (t *failFirstHandshake) NewSSLConnectJob(ctx context.Context, client *ssl.ClientContext, params socket.SSLSocketParams) *socket.ConnectJob {
	if _, seen := t.seen.LoadOrStore(params.NetworkAnonymizationKey, struct{}{}); !seen && t.failPreamble.Load() {
		return originJob(ctx, client.Runner, nil, base.ERR_FAILED)
	}
	return t.testOrigin.NewSSLConnectJob(ctx, client, params)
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
			if index < len(p.tunnels) {
				prev = p.tunnels[index].urlGetter
			}
			transport.failPreamble.Store(flags&2 != 0)
			tcp, err := p.DialContext(ctx, target)
			if err != nil {
				panic(err)
			}
			conn := tcp.(*connection)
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
				conn.lastWriteTime[serverSide] = p.now()
			}
			all = append(all, conn)
		}
		if flags&8 != 0 && len(all) > 0 {
			all[int(s[pos+3])%len(all)].lastWriteTime[serverSide] = p.now()
		}
		if flags&16 != 0 {
			p.session.Runner.Call(p.cleanUpIdleConnections)
		}
		trace.WriteByte('[')
		for i, c := range all {
			if p.connectionByID[c.id] == c {
				trace.WriteString(strconv.Itoa(i) + ",")
			}
		}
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
