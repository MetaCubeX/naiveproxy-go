package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

// aioquic 1.9.3 requires a spare client CID to reply on an alternate
// path. Chromium uses a zero-length client CID. Use a loopback-only Caddy
// process supporting zero-length client CIDs for active path validation.
func migrationPeer(t *testing.T) *interopServer {
	t.Helper()
	bin := os.Getenv("NAIVE_CADDY")
	if bin == "" {
		t.Skip("set NAIVE_CADDY to a Caddy binary supporting HTTP/3")
	}
	dir := t.TempDir()
	confText := "[req]\ndistinguished_name = dn\nx509_extensions = extensions\n[dn]\n[extensions]\nsubjectAltName=DNS:proxy.example\nbasicConstraints=critical,CA:TRUE\n"
	if err := os.WriteFile(filepath.Join(dir, "cert.cnf"), []byte(confText), 0600); err != nil {
		t.Fatal(err)
	}
	key := exec.Command("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-sha256", "-days", "1", "-nodes", "-keyout", "key.pem", "-out", "root.pem", "-subj", "/CN=proxy.example", "-config", "cert.cnf")
	key.Dir = dir
	if out, err := key.CombinedOutput(); err != nil {
		t.Fatalf("openssl: %v %s", err, out)
	}
	roots, err := os.ReadFile(filepath.Join(dir, "root.pem"))
	if err != nil {
		t.Fatal(err)
	}
	v, err := cert.NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	port := testutil.StartCaddy(t, bin, dir, func(port int) string {
		return fmt.Sprintf(`{
 admin off
 persist_config off
 auto_https off
}
https://:%d {
 bind 127.0.0.1
 tls root.pem key.pem
 respond "source={http.request.remote.port}"
}
`, port)
	})
	return &interopServer{pool: newRunningSessionPool(t), key: testProxyKey(port), c: ssl.NewClientContext(ssl.NewNaiveConfigService(), v).NewQUICCryptoConfig(map[string]struct{}{"proxy.example": {}, "another.example": {}}), port: port}
}

func expectSourcePort(t *testing.T, s *Session, st *Stream, port uint16) {
	t.Helper()
	expectSourceReply(t, sendSourceRequest(t, s, st), port)
}

func sendSourceRequest(t *testing.T, s *Session, st *Stream) *Stream {
	t.Helper()
	if st == nil {
		var err error
		st, err = s.OpenStream(context.Background())
		if err != nil {
			t.Fatal(err)
		}
	}
	// HEADERS containing a static-only QPACK GET / for proxy.example.
	fieldSection := append([]byte{0, 0, 0xd1, 0xd7, 0xc1, 0x50, 13}, []byte("proxy.example")...)
	frame := append([]byte{1, byte(len(fieldSection))}, fieldSection...)
	// Send FIN with HEADERS, as WriteHeaders does for a bodyless GET.
	// Otherwise Caddy can send STOP_SENDING before a separate CloseWrite.
	if err := st.testWrite(frame, true); err != nil {
		t.Fatal(err)
	}
	return st
}

func expectSourceReply(t *testing.T, st *Stream, ports ...uint16) {
	t.Helper()
	b, err := io.ReadAll(newTestStreamReader(st, 4*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range ports {
		if bytes.HasSuffix(b, []byte(fmt.Sprintf("source=%d", port))) {
			return
		}
	}
	t.Fatalf("unexpected port from Caddy: %x, want one of %v", b, ports)
}
