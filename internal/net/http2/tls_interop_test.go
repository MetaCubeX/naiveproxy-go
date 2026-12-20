package http2

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestTLSConnect(t *testing.T) {
	python := os.Getenv("H2_TEST_PYTHON")
	if python == "" {
		t.Skip("Set H2_TEST_PYTHON to a Python installation with hyper-h2 and cryptography")
	}
	for _, version := range []string{"TLSv1_3", "TLSv1_2"} {
		t.Run(version, func(t *testing.T) {
			const streams = 8
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, python, "-B", "../../../tools/interop/http2_peer.py", dir, version, strconv.Itoa(streams))
			cmd.Stderr = os.Stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				if cmd.ProcessState == nil {
					cmd.Wait()
				}
			}()
			var port, target int
			if _, err = fmt.Fscan(bufio.NewReader(stdout), &port, &target); err != nil {
				t.Fatal(err)
			}
			roots, err := os.ReadFile(filepath.Join(dir, "root.pem"))
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := cert.NewVerifier(roots)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := new(net.Dialer).DialContext(ctx, "tcp", "127.0.0.1:"+strconv.Itoa(port))
			if err != nil {
				t.Fatal(err)
			}
			raw.SetDeadline(time.Now().Add(12 * time.Second))
			client := ssl.NewClientContext(ssl.NewNaiveConfigService(), verifier)
			cfg := ssl.SocketConfig{ALPNProtos: []string{"h2", "http/1.1"}, ApplicationSettings: map[string][]byte{"h2": {}}}
			if client.ShouldAdvertiseTrustAnchorIDs() {
				cfg.TrustAnchorIDs = client.SelectAllTrustAnchorIDs()
			}
			tls := client.CreateSSLClientSocket(raw, base.HostPortPair{Host: "proxy.example", Port: uint16(port)}, cfg)
			defer tls.Close()
			if err := tls.ConnectForProxy(ctx); err != nil {
				t.Fatal(err)
			}
			if tls.NegotiatedProtocol() != "h2" {
				t.Fatal(tls.NegotiatedProtocol())
			}
			s, err := CreateAvailableSessionFromSocket(SessionKey{}, tls, serverproperties.NewServerProperties())
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			// The first CONNECT is still on the nested TLS callback stack.
			// A concurrent pool hit must not reserve stream ID 1 ahead of it.
			first, err := s.RequestStream(ctx, tls.FinishProxyConnect)
			if err != nil {
				t.Fatal(err)
			}
			if tls.ProxyConnectDone() == nil {
				t.Fatal("TLS connect callback returned before CONNECT was queued")
			}
			req := testutil.Request{Priority: spdy.DefaultPriority, Headers: common.Headers{
				{Name: ":method", Value: "CONNECT"}, {Name: ":authority", Value: "127.0.0.1:" + strconv.Itoa(target)},
				{Name: "proxy-authorization", Value: "Basic ZGVtbzpwYXNz"},
			}}
			results := make(chan error, streams)
			for i := streams - 1; i >= 0; i-- {
				go func(i int) {
					var r *testutil.Response
					var err error
					if i == 0 {
						err = first.SendRequestHeaders(ctx, headerblock.New(req.Headers), false)
						if err == nil {
							r, err = testutil.ReadResponse(ctx, first)
						}
					} else {
						r, err = testutil.RoundTrip(ctx, s, req)
					}
					if err != nil {
						results <- err
						return
					}
					if r.StatusCode != 200 || headerblock.Get(r.Headers, "padding-type-reply") != "0" {
						results <- fmt.Errorf("response %+v", r)
						return
					}
					st := r.Body
					if i == 0 && st.(*Stream).ID() != 1 {
						t.Errorf("first CONNECT acquired stream %d", st.(*Stream).ID())
					}
					st.SetDeadline(time.Now().Add(10 * time.Second))
					sent := make(chan error, 1)
					data := bytes.Repeat([]byte{0xa5, byte(i)}, 125000+i)
					go func() {
						_, e := st.Write(data)
						if e == nil {
							e = st.CloseWrite()
						}
						sent <- e
					}()
					echoed, err := io.ReadAll(st)
					if err == nil && !bytes.Equal(echoed, data) {
						err = fmt.Errorf("stream %d got %d bytes", st.(*Stream).ID(), len(echoed))
					}
					if e := <-sent; err == nil {
						err = e
					}
					st.Close()
					results <- err
				}(i)
			}
			for i := 0; i < streams; i++ {
				if e := <-results; e != nil {
					t.Error(e)
				}
			}
			if err = cmd.Wait(); err != nil {
				t.Fatal(err)
			}
		})
	}
}
