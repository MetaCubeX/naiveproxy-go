package naive

import (
	"bytes"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/http"
	"github.com/metacubex/naiveproxy-go/internal/net/http/httputil"
)

func FuzzPreambleLinks(f *testing.F) {
	for _, s := range []string{"<link href='main.css'><img src=/a.png>", "<script src='a+b.js?q=?'>", "<img src='//other.test:8443/a.jpg'>", "<link href=\"/a%0d.css#f\">", "<script src=/>"} {
		f.Add(s)
	}
	p := newTestHeaders()
	defer p.close()
	f.Fuzz(func(t *testing.T, html string) {
		if len(html) > 65536 {
			t.Skip()
		}
		for _, link := range extractLinkAndScriptURLs(html) {
			gurl := p.root.Resolve(link)
			if !gurl.IsValid() || gurl.Host() != p.root.Host() || gurl.EffectiveIntPort() != p.root.EffectiveIntPort() {
				continue
			}
			for _, ext := range []string{"css", "js", "png"} {
				var h http.RequestHeaders
				p.addHeaders(gurl.PathForRequestPiece(), ext, &h)
				if path, found := h.GetHeader("_path"); !found || !httputil.IsValidHeaderValue(path) || gurl.PathForRequestPiece() != path {
					t.Fatal("invalid path field")
				}
			}
		}
	})
}
func FuzzPaddingFrames(f *testing.F) {
	f.Add([]byte{0, 0, 0, 0, 1, 1, 'a', 0}, uint8(2))
	f.Add(bytes.Repeat([]byte{0, 2, 1, 'a', 'b', 0}, 10), uint8(4))
	f.Fuzz(func(t *testing.T, data []byte, stride byte) {
		a, b := paddingFramer{maxReadFrames: firstPaddings}, paddingFramer{maxReadFrames: firstPaddings}
		out := make([]byte, len(data))
		want := out[:a.read(data, out)]
		got := bytes.Clone(data)
		n := 0
		for pos := 0; pos < len(data); {
			end := pos + int(stride) + 1
			if end > len(data) {
				end = len(data)
			}
			n += b.read(got[pos:end], got[n:])
			pos = end
		}
		if a != b || !bytes.Equal(got[:n], want) {
			t.Fatal("fragmentation changed padding decoding")
		}
	})
}
