package socket

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

type trackedTCPConn struct {
	net.Conn
	closes int
}

func (c *trackedTCPConn) Close() error {
	c.closes++
	return nil
}

func TestSSLFallbackResetsTransportOnce(t *testing.T) {
	for _, code := range []base.NetError{base.ERR_CONNECTION_CLOSED, base.ERR_CONNECTION_RESET, base.ERR_SSL_PROTOCOL_ERROR, base.ERR_SSL_VERSION_OR_CIPHER_MISMATCH} {
		raw := new(trackedTCPConn)
		j := sslConnectJob{ConnectJob: ConnectJob{Context: context.Background()}, sslSocket: ssl.NewClientContext(ssl.NewNaiveConfigService(), nil, ssl.NewClientSessionCache()).CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{}, ssl.SocketConfig{}), nextState: sslNone, disableLegacyCryptoWithFallback: true}
		cause := fmt.Errorf("TLS connect: %w", code)
		if err := j.doSSLConnectComplete(cause); err != nil || j.nextState != sslTransportConnect || j.sslSocket != nil || j.nestedSocket != nil || raw.closes != 1 || j.disableLegacyCryptoWithFallback {
			t.Fatalf("%v: restart state %+v, closed %d, err %v", code, j, raw.closes, err)
		}
		j.nextState = sslNone
		if err := j.doSSLConnectComplete(cause); !errors.Is(err, code) || j.nextState != sslNone {
			t.Fatalf("unexpected second attempt: %v, %v", j.nextState, err)
		}
	}
}

func TestSSLDoesNotRestartOtherFailures(t *testing.T) {
	j := sslConnectJob{ConnectJob: ConnectJob{Context: context.Background()}, nextState: sslNone, disableLegacyCryptoWithFallback: true}
	for _, code := range []base.NetError{base.ERR_TIMED_OUT, base.ERR_CERT_AUTHORITY_INVALID, base.ERR_SSL_CLIENT_AUTH_CERT_NEEDED} {
		if err := j.doSSLConnectComplete(code); !errors.Is(err, code) || j.nextState != sslNone {
			t.Fatalf("%v: state %v err %v", code, j.nextState, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	j.Context = ctx
	if err := j.doSSLConnectComplete(base.ERR_CONNECTION_RESET); err != context.Canceled || j.nextState != sslNone {
		t.Fatalf("cancelled: %v %v", j.nextState, err)
	}
}

func TestDisabledECHDoesNotRestart(t *testing.T) {
	j := sslConnectJob{
		ConnectJob:            ConnectJob{Context: context.Background()},
		client:                ssl.NewClientContext(ssl.NewNaiveConfigServiceWithECHMode(base.EchDisabled), nil, ssl.NewClientSessionCache()),
		serviceEndpointResult: ServiceEndpoint{ECHConfigList: []byte{0, 0}},
		nextState:             sslNone,
	}
	if rv := j.doSSLConnectComplete(base.ERR_ECH_NOT_NEGOTIATED); rv != base.ERR_ECH_NOT_NEGOTIATED || j.nextState != sslNone || j.echRetryConfigs != nil {
		t.Fatalf("disabled ECH restarted the job: %v, state %v", rv, j.nextState)
	}
}

func TestSSLTransportFailureBeforeHandshake(t *testing.T) {
	raw := new(trackedTCPConn)
	var calls int
	network := Network{
		Resolve: func(context.Context) (ServiceEndpoint, error) {
			return ServiceEndpoint{AddrPort: netip.MustParseAddrPort("[::1]:443")}, nil
		},
		Dial: func(context.Context, string, netip.AddrPort) (net.Conn, error) {
			calls++
			return raw, base.ERR_CONNECTION_RESET
		},
	}
	client := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil, ssl.NewClientSessionCache())
	client.Runner = testRunner(t)
	conn, err := runConnectJob(network.NewSSLConnectJob(context.Background(), client, SSLSocketParams{}))
	client.Runner.Close()
	if conn != nil || err != base.ERR_CONNECTION_RESET || calls != 1 || raw.closes != 1 {
		t.Fatalf("connection %v, result %v, attempts %d, closes %d", conn, err, calls, raw.closes)
	}
}

func TestSSLNestedTransportOwnership(t *testing.T) {
	raw := new(trackedTCPConn)
	j := sslConnectJob{
		ConnectJob: ConnectJob{Context: context.Background()},
		client:     ssl.NewClientContext(ssl.NewNaiveConfigService(), nil, ssl.NewClientSessionCache()),
		network: Network{
			Resolve: func(context.Context) (ServiceEndpoint, error) {
				return ServiceEndpoint{AddrPort: netip.MustParseAddrPort("127.0.0.1:443")}, nil
			},
			Dial: func(context.Context, string, netip.AddrPort) (net.Conn, error) {
				return raw, nil
			},
		},
	}
	j.Runner = testRunner(t)
	done := make(chan error, 1)
	j.Runner.Call(func() {
		if rv := j.doTransportConnect(); rv != base.ERR_IO_PENDING {
			done <- rv
			return
		}
		// Stop between the two states to inspect the ownership transfer.
		j.nestedConnectJob.Delegate = func(err error) { done <- err }
	})
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	j.Runner.Call(func() {
		tcp := j.nestedConnectJob
		stream := tcp.Socket().(*base.HostStream)
		if stream.Conn != raw || j.nestedSocket != nil || tcp.finalServiceEndpoint == nil {
			t.Error("transport did not keep its socket and endpoint until completion")
			return
		}
		if err := j.doTransportConnectComplete(nil); err != nil || j.nestedSocket != stream || tcp.PassSocket() != nil {
			t.Errorf("transport handoff failed: %v", err)
			return
		}
		if j.serviceEndpointResult.IsValid() || tcp.finalServiceEndpoint == nil {
			t.Error("endpoint moved before DoSSLConnect")
		}
		// The empty server name fails Init before writing the ClientHello.
		if err := j.doSSLConnect(); err != base.ERR_UNEXPECTED || j.nestedSocket != nil || j.nestedConnectJob != nil || j.sslSocket == nil {
			t.Errorf("TLS did not take ownership before Connect: %v", err)
		}
		if tcp.finalServiceEndpoint != nil || j.serviceEndpointResult.AddrPort != netip.MustParseAddrPort("127.0.0.1:443") {
			t.Error("TLS did not take the verified service endpoint")
		}
		if state, established := j.GetLoadState(), j.HasEstablishedConnection(); state != base.LoadStateSSLHandshake || !established {
			t.Errorf("during handshake: %v, %t", state, established)
		}
		if j.resetStateForRestart() != base.ERR_IO_PENDING || j.sslSocket != nil || j.cancel != nil {
			t.Error("restart retained the transport or timer")
		}
	})
	j.Runner.Close()
	if raw.closes != 1 {
		t.Fatalf("transport closed %d times", raw.closes)
	}
}

func TestSSLCertificateErrorPassesSocket(t *testing.T) {
	raw := new(trackedTCPConn)
	socket := ssl.NewClientContext(ssl.NewNaiveConfigService(), nil, ssl.NewClientSessionCache()).CreateSSLClientSocket(&base.HostStream{Conn: raw}, base.HostPortPair{}, ssl.SocketConfig{})
	j := sslConnectJob{ConnectJob: ConnectJob{Context: context.Background()}, sslSocket: socket, nextState: sslNone}
	if rv := j.doSSLConnectComplete(base.ERR_CERT_AUTHORITY_INVALID); rv != base.ERR_CERT_AUTHORITY_INVALID || j.sslSocket != nil {
		t.Fatalf("certificate error was not preserved: %v", rv)
	}
	if got := j.PassSocket(); got != socket || j.PassSocket() != nil || raw.closes != 0 {
		t.Fatal("certificate error did not transfer the socket exactly once")
	}
	_ = socket.Close()
	_ = socket.Close()
	if raw.closes != 1 {
		t.Fatalf("transport closed %d times", raw.closes)
	}
}
