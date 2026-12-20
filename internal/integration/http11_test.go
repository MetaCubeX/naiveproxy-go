package integration_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// Both partitions begin with h2. The peer resets the first root request
// and sends GOAWAY for the second. Each real CONNECT must negotiate h1.
func TestHTTP11RequiredOnPreamble(t *testing.T) {
	python := os.Getenv("H2_TEST_PYTHON")
	if python == "" {
		t.Skip("set H2_TEST_PYTHON to enable TLS proxy tests")
	}
	for _, version := range []string{"TLSv1_2", "TLSv1_3"} {
		t.Run(version, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, python, "-B", "../../tools/interop/http11_required.py", dir, version)
			cmd.Stderr = os.Stderr
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err = cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				cancel()
				if cmd.ProcessState == nil {
					_ = cmd.Wait()
				}
			}()
			cfg := proxyConfig("https")
			cfg.InsecureConcurrency = 2
			if _, err = fmt.Fscan(bufio.NewReader(out), &cfg.Port); err != nil {
				t.Fatal(err)
			}
			cfg.RootCAs, err = os.ReadFile(filepath.Join(dir, "root.pem"))
			if err != nil {
				t.Fatal(err)
			}
			cfg.Resolve = func(_ context.Context, host string) (netip.Addr, error) {
				if host != cfg.Server {
					return netip.Addr{}, testutil.ErrUnexpectedNetwork
				}
				return netip.MustParseAddr("127.0.0.1"), nil
			}
			var calls atomic.Int32
			cfg.Dialer = testutil.DialFunc(func(ctx context.Context, n, a string) (net.Conn, error) {
				if n != "tcp" || a != "127.0.0.1:"+strconv.Itoa(cfg.Port) {
					return nil, testutil.ErrUnexpectedNetwork
				}
				calls.Add(1)
				return new(net.Dialer).DialContext(ctx, n, a)
			})
			client, err := naiveproxy.NewClient(cfg)
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			for i := 0; i < 2; i++ {
				conn, err := client.DialContext(ctx, "tcp", "target.invalid:443")
				if err != nil {
					t.Fatalf("partition %d: %v", i, err)
				}
				if err = conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				if _, err = io.WriteString(conn, "ping"); err != nil {
					t.Fatal(err)
				}
				var b [4]byte
				if _, err = io.ReadFull(conn, b[:]); err != nil || string(b[:]) != "pong" {
					t.Fatalf("reply %q: %v", b, err)
				}
				_ = conn.Close()
			}
			if err = cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			if calls.Load() != 4 {
				t.Fatalf("got %d connections", calls.Load())
			}
		})
	}
}
