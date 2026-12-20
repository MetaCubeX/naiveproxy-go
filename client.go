package naiveproxy

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	"github.com/metacubex/naiveproxy-go/internal/net/tools/naive"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

// Dialer opens connections to a resolved proxy address in IP:port form.
// The network is "tcp" for HTTP and HTTPS or "udp" for QUIC. A UDP
// connection must preserve datagram boundaries. Implementations must
// support concurrent calls and honor cancellation during setup.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

// Config describes a single proxy. Only Server, Port, Dialer and Resolve
// are required. The client never resolves or dials a tunnel destination locally.
type Config struct {
	Server   string // Required. Proxy hostname or IP address without a port.
	Port     int    // Required. Proxy port in the range 1–65535.
	Username string // Optional. Basic authentication username without URL escaping.
	Password string // Optional. Basic authentication password without URL escaping.
	Protocol string // Optional. "https" (default), "http" or "quic".

	// Optional. ServerName overrides the proxy origin and certificate name.
	// It defaults to Server and does not change the dial address.
	ServerName string

	// Optional. InsecureConcurrency selects the number of network partitions
	// used in round-robin order. Zero uses one partition, which supports
	// concurrent streams. More partitions weaken traffic analysis protection.
	InsecureConcurrency int
	ExtraHeaders        string // Optional. Additional CONNECT headers separated by CRLF.

	// Optional. IdleTimeout limits tunnel inactivity in whole seconds.
	// Zero selects 10 minutes (5 on Android). Cleanup runs once per minute.
	IdleTimeout time.Duration

	// Optional. TunnelTimeout sets the HTTPS or QUIC partition lifetime in
	// whole seconds. Zero selects 30 minutes (10 on Android). Expired partitions
	// rotate on their next use and keep existing streams with a shorter idle limit.
	TunnelTimeout time.Duration

	// Optional. RootCAs replaces the Chrome Root Store with a PEM bundle.
	// A nil slice selects the built-in store. A non-nil slice must contain
	// at least one usable certificate. HTTP ignores this field.
	RootCAs []byte

	// Required. Dialer uses Port and the IP address returned by Resolve.
	Dialer Dialer

	// Required. Resolve maps Server to one IP address, even when Server is
	// an IP literal. It must support concurrent calls and honor the context.
	Resolve func(context.Context, string) (netip.Addr, error)

	// Optional. ResolveECH returns a wire-format ECHConfigList for the proxy's
	// ServerName, including the two-byte list length. If set, HTTPS and
	// QUIC require ECH and cleartext HTTP is invalid. Like Resolve, this
	// callback must support concurrent calls and honor cancellation.
	// A nil callback keeps NaiveProxy's default ECH GREASE behavior.
	ResolveECH func(ctx context.Context, serverName string) ([]byte, error)
}

// Client manages the sessions and tunnels for one proxy. It is safe for
// concurrent use. Use [NewClient] to create a Client and do not copy it.
type Client struct {
	config   Config
	settings naive.Config
	verifier *cert.Verifier

	start sync.Once
	proxy *naive.Proxy
}

// NewClient validates the proxy configuration without opening a socket.
func NewClient(cfg Config) (*Client, error) {
	if cfg.Dialer == nil || cfg.Resolve == nil {
		return nil, errors.New("naive: dialer and resolver are required")
	}
	if cfg.Protocol == "" {
		cfg.Protocol = "https"
	}
	if cfg.Protocol == "http" && cfg.ResolveECH != nil {
		return nil, errors.New("naive: ECH requires https or quic")
	}
	if !validHost(cfg.Server) || cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("naive: invalid server or port")
	}

	if cfg.ServerName == "" {
		cfg.ServerName = cfg.Server
	}
	if !validHost(cfg.ServerName) {
		return nil, errors.New("naive: invalid server name")
	}
	options, err := cfg.naiveOptions()
	if err != nil {
		return nil, err
	}
	settings := naive.NewConfig()
	if err := settings.Parse(options); err != nil {
		return nil, err
	}

	var verifier *cert.Verifier
	if cfg.Protocol != "http" {
		verifier, err = cert.NewVerifier(cfg.RootCAs)
		if err != nil {
			return nil, err
		}
	}
	cfg.RootCAs = nil
	cfg.Username, cfg.Password, cfg.ExtraHeaders = "", "", ""
	return &Client{config: cfg, settings: settings, verifier: verifier}, nil
}

// naiveOptions converts Go durations and fields to the integer seconds
// and proxy URI accepted by NaiveConfig. Parse applies the proxy defaults
// and positive-value checks.
func (cfg Config) naiveOptions() (naive.Options, error) {
	if cfg.InsecureConcurrency < math.MinInt32 || cfg.InsecureConcurrency > math.MaxInt32 {
		return naive.Options{}, errors.New("naive: invalid insecure-concurrency")
	}
	if !wholeSeconds(cfg.TunnelTimeout) {
		return naive.Options{}, errors.New("naive: invalid tunnel-timeout")
	}
	if !wholeSeconds(cfg.IdleTimeout) {
		return naive.Options{}, errors.New("naive: invalid idle-timeout")
	}
	switch cfg.Protocol {
	case "http", "https", "quic":
	default:
		return naive.Options{}, fmt.Errorf("naive: unsupported protocol %q", cfg.Protocol)
	}
	address := base.HostPortPair{Host: cfg.ServerName, Port: uint16(cfg.Port)}
	return naive.Options{
		InsecureConcurrency: cfg.InsecureConcurrency,
		TunnelTimeout:       int(cfg.TunnelTimeout / time.Second),
		IdleTimeout:         int(cfg.IdleTimeout / time.Second),
		ExtraHeaders:        cfg.ExtraHeaders,
		Proxy:               base.ProxyURI(cfg.Protocol, address, cfg.Username, cfg.Password),
	}, nil
}

func wholeSeconds(d time.Duration) bool {
	return d%time.Second == 0 && d >= math.MinInt32*time.Second && d <= math.MaxInt32*time.Second
}

func validHost(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == ""
	}
	if host == "" || len(host) > 254 {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}

func requestEndpoint(address string) (url.SchemeHostPort, error) {
	host, service, err := net.SplitHostPort(address)
	if err != nil {
		return url.SchemeHostPort{}, err
	}
	port, err := strconv.ParseUint(service, 10, 16)
	if err != nil || len(host) > 255 {
		return url.SchemeHostPort{}, base.ERR_ADDRESS_INVALID
	}
	if ip, err := netip.ParseAddr(host); err == nil && ip.Zone() != "" {
		return url.SchemeHostPort{}, base.ERR_ADDRESS_INVALID
	}
	return naive.RequestEndpoint(base.HostPortPair{Host: host, Port: uint16(port)})
}

// DialContext opens a TCP tunnel to address, which must have the form
// host:port. A proxy may use port zero for a reserved CONNECT destination.
// The network must be tcp, tcp4 or tcp6. The returned [net.Conn]
// supports CloseWrite and reports the configured proxy as its remote address.
// Canceling ctx after a successful return has no effect on the tunnel.
func (c *Client) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, net.UnknownNetworkError(network)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	endpoint, err := requestEndpoint(address)
	if err != nil {
		return nil, err
	}
	c.start.Do(c.startProxy)
	if c.proxy == nil {
		return nil, net.ErrClosed
	}
	conn, err := c.proxy.DialContext(ctx, endpoint)
	if err != nil {
		return nil, err
	}
	return &tunnelConn{Conn: conn, proxy: serverAddr(net.JoinHostPort(c.config.Server, strconv.Itoa(c.config.Port)))}, nil
}

// startProxy replaces the listener setup in naive_proxy_bin.cc. The
// proxy shares one network context across its transient keys.
func (c *Client) startProxy() {
	c.proxy = naive.NewProxy(c.settings, c.networkSessionContext())
}

// Close cancels pending dials and closes all sessions and tunnels.
// It is safe to call Close multiple times.
func (c *Client) Close() error {
	// Prevent creation if the first dial hasn't started yet. Once created,
	// the proxy itself serializes shutdown and rejects subsequent dials.
	c.start.Do(func() {})
	if c.proxy != nil {
		c.proxy.Close()
	}
	return nil
}

type serverAddr string

func (a serverAddr) Network() string { return "tcp" }
func (a serverAddr) String() string  { return string(a) }

type tunnelConn struct {
	net.Conn
	proxy serverAddr
}

func (c *tunnelConn) RemoteAddr() net.Addr { return c.proxy }
func (c *tunnelConn) CloseWrite() error    { return c.Conn.(interface{ CloseWrite() error }).CloseWrite() }
