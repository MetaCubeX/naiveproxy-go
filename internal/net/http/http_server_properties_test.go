package http

import (
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/serverproperties"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func TestHTTP11Required(t *testing.T) {
	var f wire.Framer
	for _, tt := range []struct {
		name   string
		signal []byte
	}{
		{"rst", f.SerializeRstStream(wire.NewRstStreamIR(1, decoder.HTTP11Required))},
		{"goaway", f.SerializeGoAway(wire.NewGoAwayIR(3, decoder.HTTP11Required, "HTTP/1.1 only"))},
	} {
		t.Run(tt.name, func(t *testing.T) {
			props := serverproperties.NewServerProperties()
			origin := url.NewSchemeHostPort("https", "proxy.test", 443)
			key := SpdySessionKey{HostPortPair: base.HostPortPair{Host: "proxy.test", Port: 443}, NetworkAnonymizationKey: base.CreateTransient()}
			s, server := pipeSessionWithProperties(t, key, props, nil)
			a := openStream(t, s, server, 1)
			b := openStream(t, s, server, 3)
			// A reset for an unknown stream is ignored.
			sendFrames(t, server, f.SerializeRstStream(wire.NewRstStreamIR(5, decoder.HTTP11Required)), f.SerializePing(wire.NewPingIR(7)))
			checkFrame(t, server, "0000080601000000000000000000000007")
			if props.RequiresHTTP11(origin, key.NetworkAnonymizationKey) {
				t.Fatal("unknown stream changed ALPN policy")
			}
			sendFrames(t, server, tt.signal)
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			if _, err := a.ReadResponse(ctx); !errors.Is(err, base.ERR_HTTP_1_1_REQUIRED) {
				t.Fatal(err)
			}
			if _, err := b.ReadResponse(ctx); !errors.Is(err, base.ERR_HTTP_1_1_REQUIRED) {
				t.Fatal(err)
			}
			if !props.RequiresHTTP11(origin, key.NetworkAnonymizationKey) || props.RequiresHTTP11(origin, base.CreateTransient()) {
				t.Fatal("HTTP/1.1 decision was lost or leaked between network keys")
			}
			if s.CanOpenStream() || !errors.Is(s.Err(), base.ERR_HTTP_1_1_REQUIRED) {
				t.Fatalf("session error %v", s.Err())
			}
			// Chromium omits the normal error GOAWAY in this drain path.
			if _, err := readFrame(server); err != io.EOF {
				t.Fatalf("expected direct close, got %v", err)
			}
		})
	}
}

func TestHTTP11RequiredBareIPv6(t *testing.T) {
	props := serverproperties.NewServerProperties()
	key := SpdySessionKey{HostPortPair: base.HostPortPair{Host: "2001:db8::1", Port: 443}, NetworkAnonymizationKey: base.CreateTransient()}
	s, server := pipeSessionWithProperties(t, key, props, nil)
	var f wire.Framer
	sendFrames(t, server, f.SerializeGoAway(wire.NewGoAwayIR(0, decoder.HTTP11Required, "")))
	if _, err := server.Read(make([]byte, 1)); err != io.EOF {
		t.Fatal("GOAWAY did not drain the session", err)
	}
	if !errors.Is(s.Err(), base.ERR_HTTP_1_1_REQUIRED) || props.RequiresHTTP11(url.NewSchemeHostPort("https", "[2001:db8::1]", 443), key.NetworkAnonymizationKey) {
		t.Fatal("bare IPv6 does not produce a canonical origin", s.Err())
	}
}
