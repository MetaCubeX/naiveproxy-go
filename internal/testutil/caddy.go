package testutil

import (
	"bytes"
	"crypto/rand"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// StartCaddy starts the optional loopback test server. Its TCP listener
// opens before HTTP/3. Caddy sends --pingback only after loading the
// entire configuration, so the first QUIC datagram belongs to the test.
func StartCaddy(t *testing.T, binary, dir string, config func(int) string) int {
	t.Helper()
	ready, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ready.Close()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	if err := os.WriteFile(filepath.Join(dir, "Caddyfile"), []byte(config(port)), 0600); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(dir, "caddy.log")
	log, err := os.Create(logFile)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(binary, "run", "--config", "Caddyfile", "--adapter", "caddyfile", "--pingback", ready.Addr().String())
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "XDG_CONFIG_HOME="+dir, "XDG_DATA_HOME="+dir, "HOME="+dir)
	cmd.Stdin = bytes.NewReader(nonce[:])
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		ready.Close()
		close(done)
	}()
	t.Cleanup(func() {
		cmd.Process.Kill()
		<-done
		if t.Failed() {
			out, _ := os.ReadFile(logFile)
			if len(out) > 4096 {
				out = out[len(out)-4096:]
			}
			t.Logf("%s", out)
		}
	})

	until := time.Now().Add(6 * time.Second)
	if err := ready.SetDeadline(until); err != nil {
		t.Fatal(err)
	}
	ack, err := ready.Accept()
	if err != nil {
		t.Fatal("Caddy startup", err)
	}
	defer ack.Close()
	if err := ack.SetReadDeadline(until); err != nil {
		t.Fatal(err)
	}
	var got [16]byte
	if _, err := io.ReadFull(ack, got[:]); err != nil {
		t.Fatal("Caddy pingback", err)
	}
	if got != nonce {
		t.Fatal("wrong Caddy pingback")
	}
	return port
}
