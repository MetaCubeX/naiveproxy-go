package http

import (
	"math/rand"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func authOriginForReference(id byte) url.SchemeHostPort {
	origin := testAuthOrigin
	if id&1 != 0 {
		origin.Host = "other.test"
	}
	if id&2 != 0 {
		origin.Scheme = "http"
	}
	if id&4 != 0 {
		origin.Port = 8443
	}
	return origin
}

func authResultForReference(err error) string {
	if err == nil {
		return "0"
	}
	return strconv.Itoa(int(err.(netbase.NetError)))
}

// Match base::Clock in testdata/auth_adapters.h. Wall time follows
// the last tick. Only a call to NowTicks advances the reference clock.
func newReferenceAuthCache(partitioned bool) *AuthCache {
	cache := NewAuthCache(partitioned)
	var ticks time.Time
	cache.tickClock = func() time.Time {
		ticks = ticks.Add(time.Microsecond)
		return ticks
	}
	cache.clock = func() time.Time { return ticks }
	return cache
}

func projectProxyChallenge(data string) []string {
	flags, disabled := data[0], data[1]
	proxy := authOriginForReference(0)
	cache := newReferenceAuthCache(flags&64 != 0)
	if flags&8 != 0 {
		cache.Add(proxy, AuthProxy, "", AuthSchemeBasic, netbase.NetworkAnonymizationKey{}, "Basic", testAuthCredentials("user%20", "p:ass"), "/")
	}
	target := authOriginForReference(flags)
	requestURL := target.Serialize()
	if flags&16 != 0 {
		requestURL = target.Scheme + "://login@" + netbase.HostPortPairFromSchemeHostPort(target).ToString()
	}
	auth := newAuthController(AuthProxy, url.NewGURL(requestURL), netbase.CreateTransient(), cache, createDefaultAuthHandlerFactory())
	for i := 0; i < 3; i++ {
		if disabled&(1<<i) != 0 {
			auth.disableAuthScheme(AuthScheme(i))
		}
	}
	result := auth.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"})
	var headers RequestHeaders
	if auth.haveAuth() {
		auth.addAuthorizationHeader(&headers)
	}
	if flags&32 != 0 {
		cache.Add(proxy, AuthProxy, "", AuthSchemeBasic, netbase.NetworkAnonymizationKey{}, "Basic", testAuthCredentials("new", "value"), "/")
	}
	response := responseInfo{headers: parseRawHeaders(assembleRawHeaders(data[2:]))}
	rv := handleProxyAuthChallenge(auth, &response)
	out := []string{authResultForReference(result), headers.ToString(), authResultForReference(rv), bit(auth.haveAuth())}
	entry := cache.lookup(proxy, AuthProxy, "", AuthSchemeBasic, netbase.NetworkAnonymizationKey{})
	if entry != nil {
		out = append(out, base.UTF16ToUTF8(entry.credentials.Username()), strconv.Itoa(int(entry.incrementNonceCount())))
	} else {
		out = append(out, "", "")
	}
	if info := response.authChallenge; info != nil {
		return append(out, bit(info.IsProxy), info.Challenger.Scheme, info.Challenger.Host, strconv.Itoa(int(info.Challenger.Port)), info.Scheme, info.Realm, info.Path, info.Challenge)
	}
	return append(out, "0", "", "", "", "", "", "", "")
}

func projectCacheOperations(data string) []string {
	cache := newReferenceAuthCache(data[0] != 0)
	keys := [4]netbase.NetworkAnonymizationKey{{}, netbase.CreateTransient(), netbase.CreateTransient(), netbase.CreateTransient()}
	out := make([]string, 0, len(data)/7*6)
	for data = data[1:]; len(data) > 0; data = data[7:] {
		origin := authOriginForReference(data[1])
		target := AuthTarget(data[2] & 1)
		key := keys[data[2]>>1]
		realm := data[3:4]
		scheme := AuthScheme(data[4])
		text := data[5:6]
		credentials := testAuthCredentials(text, "pass")
		dir := strconv.Itoa(int(data[6] >> 2))
		path := [4]string{"", "/", "/" + dir + "/file", "/" + dir + "/sub/file"}[data[6]&3]
		var entry *authEntry
		var ok bool
		switch data[0] {
		case 0:
			entry = cache.Add(origin, target, realm, scheme, key, text, credentials, path)
		case 1:
			entry = cache.lookup(origin, target, realm, scheme, key)
		case 2:
			entry = cache.lookupByPath(origin, target, key, path)
		case 3:
			ok = cache.remove(origin, target, realm, scheme, key, credentials)
		case 4:
			ok = cache.updateStaleChallenge(origin, target, realm, scheme, key, text)
		default:
			panic("invalid cache operation")
		}
		out = append(out, strconv.Itoa(len(cache.entries)), bit(ok))
		if entry != nil {
			out = append(out, entry.authChallenge, base.UTF16ToUTF8(entry.credentials.Username()), entry.realm, strconv.Itoa(int(entry.incrementNonceCount())))
		} else {
			out = append(out, "", "", "", "")
		}
	}
	return out
}

func TestHTTPAuthReference(t *testing.T) {
	if os.Getenv("CHROMIUM_HTTP_AUTH_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	var cases []string
	r := rand.New(rand.NewSource(154))
	challenges := []string{
		"Basic", "Basic realm=demo", "Basic x=\"one,two\"", "bAsIc x=y", "Basic ,", "Basic realm=\"\"",
		"NTLM", "NTLM =", "ntlm ====", "NTLM YQ==", "Digest nonce=a", "Digest nonce=x, realm=unsupported",
		"Digest nonce=y,algorithm=MD5-sess,opaque=Z,qop=\"auth,auth-int\"", "Digest qop=auth",
		"Digest nonce=q,algorithm=sha-256-sess,stale=TRUE,userhash=true", "Digest nonce=z,algorithm=unknown",
		"Negotiate", "Test", "", " ",
	}
	add := func(flags, disabled byte, values ...string) {
		var data strings.Builder
		data.Write([]byte{0, flags, disabled})
		data.WriteString("HTTP/1.1 407 Proxy Authentication Required\r\nWWW-Authenticate: Basic\r\n")
		for _, value := range values {
			data.WriteString("Proxy-Authenticate: " + value + "\r\n")
		}
		data.WriteString("\r\n")
		cases = append(cases, data.String())
	}
	for _, flags := range []byte{0, 8, 9, 10, 12, 24, 40, 72} {
		for _, first := range challenges {
			for _, second := range challenges {
				add(flags, 0, first, second)
			}
		}
	}
	for i := 0; i < 4096; i++ {
		values := make([]string, r.Intn(6))
		for j := range values {
			values[j] = challenges[r.Intn(len(challenges))]
			if r.Intn(4) == 0 {
				suffix := make([]byte, r.Intn(9))
				r.Read(suffix)
				values[j] += string(suffix)
			}
		}
		add(byte(r.Intn(128)), byte(r.Intn(8)), values...)
	}
	// 64 operations per sequence. The first half stresses path promotion
	// within a small number of realms, the rest crosses the entry bound.
	for i := 0; i < 512; i++ {
		data := []byte{1, byte(i & 1)}
		for j := 0; j < 64; j++ {
			origin := byte(r.Intn(8))
			partition := byte(r.Intn(8))
			realm := byte('a' + r.Intn(4))
			scheme := byte(r.Intn(3))
			path := byte(r.Intn(64))
			if i < 256 {
				origin = 0
				partition &= 6
				scheme = 0
				if i < 128 {
					realm = 'a'
					path |= 2
				}
			}
			op := byte(r.Intn(7))
			if op > 4 || j == 0 {
				op = 0
			}
			data = append(data, op, origin, partition, realm, scheme, byte('A'+r.Intn(3)), path)
		}
		cases = append(cases, string(data))
	}
	peer.Compare(t, "CHROMIUM_HTTP_AUTH_REFERENCE", cases, func(input string) []string {
		if input[0] != 0 {
			return projectCacheOperations(input[1:])
		}
		return projectProxyChallenge(input[1:])
	})
}
