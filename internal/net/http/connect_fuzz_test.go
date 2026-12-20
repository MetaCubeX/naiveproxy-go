package http

import (
	"bytes"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func FuzzConnectHeaders(f *testing.F) {
	for _, input := range []string{"HTTP/1.1 200 OK\r\n\r\n", "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"x\"\r\n\r\n", "HTTP/1.0 200 OK\nPadding-Type-Reply: 1\n\n", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n"} {
		f.Add(input)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if len(s) > 32<<10 {
			t.Skip()
		}
		p := newTestStreamParser(bytes.NewBufferString(s), 443)
		h, err := p.readTestHeaders()
		if err == nil {
			if h.StatusCode == 407 {
				sanitizeProxyAuth(&responseInfo{headers: h})
				_ = chooseBestChallenge(createDefaultAuthHandlerFactory(), h, base.NetworkAnonymizationKey{}, AuthProxy, testAuthOrigin, nil)
			}
			_, _ = h.GetNormalizedHeader("Padding-Type-Reply")
			_ = h.headerValuesForTest("Content-Encoding")
		}
	})
}
