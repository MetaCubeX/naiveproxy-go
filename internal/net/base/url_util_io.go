// Adapt raw Go proxy credentials to the URL accepted by NaiveConfig.

package base

import (
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/url"
)

// ProxyURI joins the single proxy's authority and raw credentials before
// NaiveConfig tokenizes its comma-separated proxy list.
func ProxyURI(scheme string, address HostPortPair, username, password string) string {
	uri := scheme + "://"
	if username != "" || password != "" {
		uri += EscapeProxyUserInfo(username) + ":" + EscapeProxyUserInfo(password) + "@"
	}
	return uri + address.ToString()
}

// EscapeProxyUserInfo adapts the separate raw Config fields to URL user info for
// GetIdentityFromURL, including commas escaped by the proxy list.
func EscapeProxyUserInfo(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if isHostCharAlphanumeric(c) || c >= 'A' && c <= 'Z' || strings.IndexByte("$&+-._~", c) >= 0 {
			out = append(out, c)
		} else {
			out = url.AppendEscapedChar(out, c)
		}
	}
	return string(out)
}
