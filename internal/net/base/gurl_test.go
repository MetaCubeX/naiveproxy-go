package base

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func TestHostAndIdentity(t *testing.T) {
	for host, want := range map[string]string{
		"%6E%41ME.test": "name.test", "*A. b": "%2Aa.%20b", "bad%2fhost": "", "%25": "", "a\nb": "", "%0a": "", "%FF": "", "例子.测试": "", "%31%32%37.1": "127.0.0.1",
	} {
		if got, _ := CanonicalizeHost(host); got != want {
			t.Errorf("%q = %q, want %q", host, got, want)
		}
	}
	for s, want := range map[string]string{
		"\n;,\":\"": "%0A%3B%2C%22%3A%22", "foo+%2C/,=、": "foo+%2C/,=、", "a\xff;": "a%FF%3B", "%00": "%00", "a\x00%": "a%00%25", "a\x7f": "a\x7f",
	} {
		escaped := EscapeProxyUserInfo(s)
		a, b := GetIdentityFromURL(url.NewGURL("https://" + escaped + ":" + escaped + "@proxy.test:8443/"))
		if base.UTF16ToUTF8(a) != want || !equalUTF16(b, a) {
			t.Errorf("%q: %q %q", s, a, b)
		}
	}
}

func TestURLReference(t *testing.T) {
	page := url.NewGURL("https://proxy.test:8443/")
	input := []string{"", " ", "/", "http://x:80", "//host:", "//:443", "//bad:4:3", "https:%2e%2e\\a", "https:", "http://user:pw@ex.:0/;", "[1::2:3:4]", "a/..#q", "a/././/", "%2E%2e", "例子", "http://a\nb:000000080", "//[::ffff:127.0.0.1]/", "[:::]", "xn--abc", "*.com", "%00", "\x00%00", "\xff", "\xed\x9f", "\xf8", "https:/./a", "data:image/svg+xml;base64,x", "quic://x:443/y", "custom://a:10/bar", "//127.1/a", "//0x.00.0.1:65535/a", "//[::ffff:10.1.2.3]", "%3F", "//x/ a.js?x=a+b&y=%00"}
	for _, s := range []string{"data://x:80/a\tb?q\nx", "DATA://x:80/\tz", "\tDATA://host:99/a\nb", "cusTOM://a:42?", "//::", "quic://x", "quic://host:000000443?", "http://x:08x/", "https://x.:0#?x", "http://@:@host:443", "//[::1]:/foo"} {
		input = append(input, s)
	}
	for _, prefix := range []string{"", strings.Repeat("a", 49), strings.Repeat("x", 64)} {
		for _, tail := range []string{"\xc0\x80", "\xc2", "\xe0\x80", "\xe0\xa0", "\xed\xa0\x80", "\xef\xbf\xbd", "\xf0\x90\x80", "\xf0\x90\x80\x81", "\xf4\x8f\xbf\xbf", "\xf4\x90\x80\x80", "\xff", "a+b'<>%"} {
			input = append(input, "?"+prefix+tail, "custom://a"+tail+":80/p")
		}
	}
	for _, scheme := range []string{"http", "https", "ftp", "ws", "wss", "quic", "socks", "redir", "custom", "mailto", "android", "drivefs", "chromeos-steam", "steam", "materialized-view", "file"} {
		for _, authority := range []string{"EXAMPLE.org", "domain:8443", "[::1]:0", "user:pw@host:443/a/../", "bad:65536", "0x7f.1:80/?q#ref", "host:00123/a\\b"} {
			input = append(input, scheme+"://"+authority)
		}
	}
	input = append(input, "file:", "file://", "file:///a/../b", "file://localhost/C|/a", "file://[::1]/a",
		"filesystem:https://user@EXAMPLE.test:443/temporary/a/../b?q#x", "filesystem:file:///persistent/a",
		"filesystem:https://host/", "filesystem:filesystem:file:///a/b", "filesystem:custom://host/a/b")
	for i := 0; i <= 255; i++ {
		s := string([]byte{byte(i)})
		auth := EscapeProxyUserInfo("u;/:,+" + s + "🔑")
		input = append(input, "quic://"+auth+":"+auth+"@[2001:db8::c]:443")
		input = append(input, "a"+s+"c", "//a"+s+"c/a.js", "a/b"+s+"z.js?d"+s+"e", "[a::b"+s+"]")
	}
	rnd := rand.New(rand.NewSource(154))
	prefixes := []string{"", "//", "https://", "http://", "https:", "/", "/../", "?", "//[", "https://u:p@", "a/", "../", "a://", "quic://"}
	patterns := []string{"abcdABCDE01238900:.%[]", "AaFf00001283459xxX.....", "a.b.0.1::[]", "abc\\:/%20%2e.//?#<>'^\x60~", "xyz././/../%2e..", "9870.12@:/\\%#?=aA", "abcefgx9000", "aab012\x00\x01\n\r\t\x7f\x80\xe1\xc1\xfa\xbc\x99\x8f\xbd\xd0\xec\xf5\xef"}
	for i := 0; i < 50000; i++ {
		alphabet := patterns[rnd.Intn(len(patterns))]
		var b strings.Builder
		if i%2 == 0 {
			b.WriteString(prefixes[rnd.Intn(len(prefixes))])
		}
		for j := rnd.Intn(34); j > 0; j-- {
			b.WriteByte(alphabet[rnd.Intn(len(alphabet))])
		}
		if i%5 == 0 {
			b.WriteString(":8443/a.css?text+q#q")
		}
		input = append(input, b.String())
	}
	peer.Compare(t, "CHROMIUM_URL_REFERENCE", input, func(s string) []string {
		absolute := ""
		inputURL := url.NewGURL(s)
		origin := url.SchemeHostPortFromURL(inputURL)
		if origin.IsValid() {
			absolute = origin.Scheme + "://" + HostPortPairFromSchemeHostPort(origin).ToString() + inputURL.Path()
		}
		username, password := GetIdentityFromURL(inputURL)
		var removeAuth url.Replacements
		removeAuth.ClearUsername()
		removeAuth.ClearPassword()
		urlNoAuth := inputURL.ReplaceComponents(&removeAuth)
		h, _ := CanonicalizeHost(s)
		out := []string{
			origin.Serialize(), absolute, inputURL.HostNoBracketsPiece(), base.UTF16ToUTF8(username), base.UTF16ToUTF8(password),
			base.UTF16ToUTF8(base.UTF8ToUTF16(s)), urlNoAuth.Spec(), urlNoAuth.GetWithEmptyPath().Spec(),
			inputURL.GetAsReferrer().Spec(), h,
		}
		u := page.Resolve(s)
		if !u.IsValid() || u.Host() == "" || u.EffectiveIntPort() < 0 {
			return append(out, "", "", "", "")
		}
		req := u.Scheme() + "://" + GetHostAndPort(u) + u.Path()
		if u.HasQuery() {
			req += "?" + u.Query()
		}
		return append(out, req, u.ExtractFileName(), u.Spec(), u.PathForRequestPiece())
	})
}
