package naive

import (
	"bytes"
	"context"
	"encoding/binary"
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
)

type referenceHTTPTransport struct {
	http.ClientSocketFactory
	raw *captureSocket
}

func (t referenceHTTPTransport) NewTCPConnectJob(ctx context.Context, runner *chromium.SingleThreadTaskRunner) *socket.ConnectJob {
	return originJob(ctx, runner, &base.HostStream{Conn: t.raw, Runner: runner}, nil)
}

// Use the normal single-hop configuration, pool and proxy auth cache. Only
// the proxy transport is replaced with the C++ peer's scripted byte stream.
func referenceCONNECT(d *proxyDelegate, raw *captureSocket, dst base.HostPortPair, username, password string) error {
	cfg := mustParseOptions(Options{
		Proxy: base.ProxyURI("http", base.HostPortPair{Host: "proxy.test", Port: 8443}, username, password),
	})
	hc := buildURLRequestContext(cfg, normalSocketPoolLimits(), http.NetworkSessionContext{Runner: testutil.NewTaskRunner(), ClientSocketFactory: referenceHTTPTransport{raw: raw}})
	defer hc.session.Close()
	hc.delegate, hc.session.ProxyDelegate = d, d
	c := connection{proxy: &Proxy{urlRequestContext: hc}, nak: base.CreateTransient()}
	dstURL, err := RequestEndpoint(dst)
	if err != nil {
		return err
	}
	defer hc.session.Runner.Call(c.serverSocketHandle.Reset)
	ready := make(chan error, 1)
	hc.session.Runner.PostTask(func() {
		c.dial = &dialRequest{ctx: context.Background(), endpoint: dstURL}
		if rv := c.connect(func(_ *connection, rv error) { ready <- rv }); rv != base.ERR_IO_PENDING {
			ready <- rv
		}
	})
	return <-ready
}

func projectNaive(input string) []string {
	op, s := input[0], input[1:]
	switch op {
	case 'F':
		initializeNonindexCodes()
		data := make([]byte, int(s[8]))
		fillNonindexHeaderValue(binary.LittleEndian.Uint64([]byte(s)), data)
		return []string{string(data)}
	case 'P':
		raw := &captureSocket{limit: 137}
		conn := inlinePaddingSocket(raw, paddingVariant1, serverSide)
		source := sequenceReader(binary.LittleEndian.Uint64([]byte(s[:8])))
		conn.entropy = &source
		n, err := conn.Write([]byte(s[8:]), nil)
		if err != nil {
			panic(err)
		}
		return []string{strconv.Itoa(n), joinWrites(raw.writes), raw.data.String()}
	case 'R':
		stride := int(s[0]) + 1
		data := []byte(s[1:])
		var result, trace strings.Builder
		f := paddingFramer{maxReadFrames: 8}
		for len(data) > 0 {
			size := stride
			if size > len(data) {
				size = len(data)
			}
			part := data[:size]
			n := f.read(part, part)
			result.Write(part[:n])
			trace.WriteString(strconv.Itoa(n) + "/" + strconv.Itoa(f.numReadFrames) + ",")
			data = data[size:]
		}
		return []string{result.String(), trace.String()}
	case 'L':
		var list strings.Builder
		for _, v := range extractLinkAndScriptURLs(s) {
			list.WriteString(strconv.Itoa(len(v)) + ":" + v)
		}
		return []string{list.String()}
	case 'H':
		getter := newTestHeaders()
		defer getter.close()
		var headers http.RequestHeaders
		if s == "" {
			getter.addRootHeaders(&headers)
		} else {
			getter.addHeaders("/dir/file."+s+"?v=42", s, &headers)
		}
		return []string{headers.ToString()}
	case 'D':
		extra, reply, _ := strings.Cut(s[8:], "\x00")
		var headers http.RequestHeaders
		headers.AddHeadersFromString(extra)
		d := newProxyDelegate(headers, []paddingType{paddingVariant1, paddingNone})
		rng := sequenceReader(binary.LittleEndian.Uint64([]byte(s)))
		d.entropy = &rng
		send := func() string {
			wire := "HTTP/1.1 200 OK\r\n"
			if reply != "" {
				wire += reply + "\r\n"
			}
			socket := &captureSocket{reads: bytes.NewReader([]byte(wire + "\r\n"))}
			_ = referenceCONNECT(d, socket, base.HostPortPair{Host: "2001:db8::1", Port: 443}, "demo", "pass")
			return socket.data.String()
		}
		first := send()
		state := "-"
		if p, ok := d.getProxyChainPaddingType(testProxyChain(base.SchemeHTTP)); ok {
			state = p.String()
		}
		return []string{first, state, send()}
	case 'S':
		d := newProxyDelegate(nil, []paddingType{paddingVariant1, paddingNone})
		if s != "" {
			s += "\r\n"
		}
		socket := &captureSocket{reads: bytes.NewReader([]byte("HTTP/1.1 200 OK\r\n" + s + "\r\n"))}
		err := referenceCONNECT(d, socket, base.HostPortPair{Host: "dst", Port: 80}, "", "")
		typ, ok := d.getProxyChainPaddingType(testProxyChain(base.SchemeHTTP))
		if err != nil || !ok {
			return []string{"-"}
		}
		return []string{typ.String()}
	}
	panic("unknown reference command")
}
func TestNaiveReference(t *testing.T) {
	if os.Getenv("NAIVE_CLIENT_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	cases := []string{"H", "Hcss", "Hjs", "Hpng", "Havif", "Hjpeg", "S", "Spadding:", "Spadding: foo\r\npadding-type-reply: 0", "Spadding-type-reply: 1", "SPadding-Type-Reply: 2", "Spadding-type-reply: 1\r\npadding-type-reply: 0"}
	r := rand.New(rand.NewSource(154))
	pick := func(v ...string) string { return v[r.Intn(len(v))] }
	for i := 0; i < 5000; i++ {
		var seed [9]byte
		_, _ = r.Read(seed[:])
		cases = append(cases, "F"+string(seed[:]))
		size := r.Intn(1500)
		if i < 10 {
			size = []int{0, 1, 99, 100, 200, 201, 1023, 1024, 65535, 65536}[i]
		}
		data := make([]byte, size)
		_, _ = r.Read(data)
		cases = append(cases, "P"+string(seed[:8])+string(data))
		if i%2 == 0 {
			var wire []byte
			for j := r.Intn(13); j > 0; j-- {
				n := r.Intn(200)
				pad := r.Intn(64)
				wire = append(wire, 0, byte(n), byte(pad))
				wire = append(wire, bytes.Repeat([]byte{byte(j)}, n+pad)...)
			}
			wire = append(wire, data...)
			cases = append(cases, "R"+string(seed[8:])+string(wire))
		}
		var html strings.Builder
		html.WriteByte('L')
		for j := r.Intn(4) + 1; j > 0; j-- {
			html.WriteString(pick("<", " < ", "<<", "<\t") + pick("link", "Link", "SCRIPT", "img", "Imgsrc", "style", "script", "imgab", "link"))
			for k := r.Intn(5) + 1; k > 0; k-- {
				html.WriteString(pick(" ", " \n", "\r\t", "  ", "=") + pick("href", "src", "Src", "href", "HREF", "foo", "rel", "type", "src", ""))
				html.WriteString(pick(" =", "=  ", "=", "  ", "", "==") + pick("foo", "a.js", "'site.css'", "\" /a.css\"", "x>", "<img", "http://p/i.png", "\"'q", string(seed[:])))
			}
			html.WriteString(pick(">", "/>", ">", " >", ""))
		}
		cases = append(cases, html.String())
		if i%3 == 0 {
			cases = append(cases, "S"+pick("padding: 1\r\n", "", "PADDING:\r\n")+"Padding-Type-Reply:"+pick("", "0", "\t1 ", "1", "2", "0, 1", "1\r\nPadding: x", "0\r\nPadding-Type-Reply: 0", "no"))
		}
	}
	for i := 0; i < 4000; i++ {
		var word [8]byte
		_, _ = r.Read(word[:])
		extra := pick("", "Test: x", "Padding: fixed", "fastopen: custom\r\nPadding-type-request: 4", "Host: override", "Proxy-Authorization: custom", "X-Foo: 1\r\nX-foo: 2\r\nInvalid")
		reply := pick("", "padding: legacy", "padding-type-reply: 0", "padding-type-reply: 1", "padding-type-reply: 9", "padding: value\r\npadding-type-reply: 0")
		cases = append(cases, "D"+string(word[:])+extra+"\x00"+reply)
	}
	peer.Compare(t, "NAIVE_CLIENT_REFERENCE", cases, projectNaive)
}
