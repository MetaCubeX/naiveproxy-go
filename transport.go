package naiveproxy

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/socket"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

// The host resolves only the configured proxy, including literal addresses.
// A tunnel destination never reaches the resolver.
func (cfg *Config) resolveProxy(ctx context.Context) (socket.ServiceEndpoint, error) {
	var endpoint socket.ServiceEndpoint
	if err := ctx.Err(); err != nil {
		return endpoint, err
	}
	ip, err := cfg.Resolve(ctx, cfg.Server)
	if err != nil {
		return endpoint, err
	}
	if !ip.IsValid() {
		return endpoint, errors.New("naive: resolver returned an invalid address")
	}
	if cfg.ResolveECH != nil {
		if err := ctx.Err(); err != nil {
			return endpoint, err
		}
		list, err := cfg.ResolveECH(ctx, cfg.ServerName)
		if err != nil {
			return endpoint, fmt.Errorf("naive: resolve ECH config: %w", err)
		}
		if len(list) == 0 {
			return endpoint, base.ERR_STRICT_ECH_REQUIRED
		}
		endpoint.ECHConfigList = list
	}
	endpoint.AddrPort = netip.AddrPortFrom(ip.Unmap(), uint16(cfg.Port))
	return endpoint, nil
}

func (cfg *Config) dialEndpoint(ctx context.Context, network string, addr netip.AddrPort) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	conn, err := cfg.Dialer.DialContext(ctx, network, addr.String())
	if err != nil {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, err
	}
	if conn == nil {
		return nil, errors.New("naive: dialer returned a nil connection")
	}
	if err := ctx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return conn, nil
}

func (c *Client) networkSessionContext() http.NetworkSessionContext {
	ctx := http.NetworkSessionContext{
		ClientSocketFactory: http.NewClientSocketFactory(socket.Network{
			Resolve: c.config.resolveProxy,
			Dial:    c.config.dialEndpoint,
		}),
		CertVerifier: c.verifier,
	}
	if c.config.ResolveECH != nil {
		ctx.SSLConfigService = ssl.NewNaiveConfigServiceWithECHMode(base.EchStrict)
	}
	return ctx
}
