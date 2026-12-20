package http

import (
	"strconv"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

var testAuthOrigin = url.SchemeHostPort{Scheme: "https", Host: "proxy.test", Port: 443}

func testAuthCredentials(user, password string) netbase.AuthCredentials {
	return netbase.NewAuthCredentials(base.UTF8ToUTF16(user), base.UTF8ToUTF16(password))
}

func testAuthCache(origin url.SchemeHostPort, user, password string) *AuthCache {
	c := NewAuthCache(false)
	v := testAuthCredentials(user, password)
	if !v.Empty() {
		c.Add(origin, AuthProxy, "", AuthSchemeBasic, netbase.NetworkAnonymizationKey{}, "Basic", v, "/")
	}
	return c
}

func testAuthController(cache *AuthCache) *authController {
	return newAuthController(AuthProxy, makeProxyURL(netbase.NewProxyServer(netbase.SchemeHTTPS, netbase.HostPortPair{Host: "proxy.test", Port: 443})), netbase.NetworkAnonymizationKey{}, cache, createDefaultAuthHandlerFactory())
}

func TestProxyAuthCacheTakesDecodedCredentials(t *testing.T) {
	for _, tc := range []struct{ user, password string }{
		{"user%3Aname", "p%61ss%25"},
		{"", "p%40"},
		{"u%2C", ""},
		{"用户", "密🔑码"},
		{"", ""},
	} {
		a := testAuthController(testAuthCache(testAuthOrigin, tc.user, tc.password))
		a.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"})
		var headers RequestHeaders
		a.addAuthorizationHeader(&headers)
		got, ok := headers.GetHeader("Proxy-Authorization")
		if tc.user == "" && tc.password == "" {
			if ok {
				t.Fatalf("empty credentials sent %q", got)
			}
			continue
		}
		want := "Basic " + base.Base64Encode(tc.user+":"+tc.password)
		if !ok || got != want {
			t.Fatalf("credentials %q %q: got %q, want %q", tc.user, tc.password, got, want)
		}
	}
}

func TestProxyAuthOriginAndPartition(t *testing.T) {
	cache := NewAuthCache(true)
	transient := netbase.CreateTransient()
	credentials := testAuthCredentials("u", "p")
	entry := cache.Add(testAuthOrigin, AuthProxy, "", AuthSchemeBasic, netbase.NetworkAnonymizationKey{}, "Basic", credentials, "/")
	for _, tc := range []struct {
		server netbase.ProxyServer
		match  bool
	}{
		{netbase.NewProxyServer(netbase.SchemeHTTPS, netbase.HostPortPair{Host: "proxy.test", Port: 443}), true},
		{netbase.NewProxyServer(netbase.SchemeQUIC, netbase.HostPortPair{Host: "proxy.test", Port: 443}), true},
		{netbase.NewProxyServer(netbase.SchemeHTTP, netbase.HostPortPair{Host: "proxy.test", Port: 443}), false},
		{netbase.NewProxyServer(netbase.SchemeHTTPS, netbase.HostPortPair{Host: "other.test", Port: 443}), false},
		{netbase.NewProxyServer(netbase.SchemeHTTPS, netbase.HostPortPair{Host: "proxy.test", Port: 8443}), false},
	} {
		a := newAuthController(AuthProxy, makeProxyURL(tc.server), transient, cache, createDefaultAuthHandlerFactory())
		if err := a.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"}); err != nil || a.haveAuth() != tc.match {
			t.Fatalf("%v match %v error %v", tc.server, a.haveAuth(), err)
		}
		if tc.match && (a.authToken != "Basic dTpw" || a.identity.source != identSrcPathLookup) {
			t.Fatalf("%v wrong identity", tc.server)
		}
	}
	if entry.nonceCount != 3 {
		t.Fatalf("nonce count %d", entry.nonceCount)
	}
	if cache.lookup(testAuthOrigin, AuthServer, "", AuthSchemeBasic, transient) != nil {
		t.Fatal("proxy entry used by server")
	}
	cache.Add(testAuthOrigin, AuthServer, "", AuthSchemeBasic, transient, "Basic", credentials, "/")
	if cache.lookup(testAuthOrigin, AuthServer, "", AuthSchemeBasic, netbase.CreateTransient()) != nil || cache.lookup(testAuthOrigin, AuthServer, "", AuthSchemeBasic, transient) == nil {
		t.Fatal("server cache key ignored network partition")
	}
}

func TestProxyAuthReplacementDuringChallenge(t *testing.T) {
	cache := testAuthCache(testAuthOrigin, "old", "old")
	a := testAuthController(cache)
	if !a.selectPreemptiveAuth() {
		t.Fatal("initial lookup failed")
	}
	updated := testAuthCredentials("new", "new")
	cache.Add(testAuthOrigin, AuthProxy, "", AuthSchemeBasic, netbase.NetworkAnonymizationKey{}, "Basic", updated, "/")
	response := responseInfo{headers: tryToCreate("HTTP/1.1 407 Auth\nProxy-Authenticate: Basic\n\n")}
	if err := handleProxyAuthChallenge(a, &response); err != netbase.ERR_PROXY_AUTH_REQUESTED || response.authChallenge != nil || a.identity.source != identSrcRealmLookup || !a.identity.credentials.Equals(updated) {
		t.Fatalf("new credentials removed by old request %v %+v", err, response.authChallenge)
	}
}

func TestProxyAuthEntryProtectionSpace(t *testing.T) {
	var entry authEntry
	for i := 0; i < maxNumPathsPerRealmEntry; i++ {
		entry.addPath("/x/" + strconv.Itoa(i) + "/file")
	}
	var length int
	previous := entry.paths.Back().Prev()
	if !entry.hasEnclosingPath("/x/0/b/", &length) || length != 5 || previous.Value != "/x/0/" {
		t.Fatal("expected one-position path promotion by value")
	}
	entry.addPath("/z/")
	if entry.paths.Len() != maxNumPathsPerRealmEntry || entry.hasEnclosingPath("/x/1/", nil) {
		t.Fatal("wrong path eviction")
	}
	z := entry.paths.Front()
	entry.addPath("/x/file")
	if entry.paths.Len() != 2 || entry.paths.Front().Value != "/x/" || entry.paths.Back() != z || z.Value != "/z/" {
		t.Fatal("parent did not replace only its children")
	}
	if previous.Prev() != nil || previous.Next() != nil {
		t.Fatal("removed path still linked")
	}
	if entry.hasEnclosingPath("/xx/", nil) || entry.hasEnclosingPath("", nil) {
		t.Fatal("matched unrelated paths")
	}
	entry.addPath("")
	if !entry.hasEnclosingPath("", &length) || length != 0 {
		t.Fatal("missing empty path")
	}
}

func TestProxyAuthLongestPathAndEviction(t *testing.T) {
	cache := NewAuthCache(false)
	var key netbase.NetworkAnonymizationKey
	add := func(realm, path string) *authEntry {
		return cache.Add(testAuthOrigin, AuthProxy, realm, AuthSchemeBasic, key, "Basic", testAuthCredentials(realm, ""), path)
	}
	root := add("root", "/")
	first := add("a", "/a/b")
	second := add("b", "/a/")
	if cache.lookupByPath(testAuthOrigin, AuthProxy, key, "/a/file") != first {
		t.Fatal("wrong best path tie break")
	}
	if add("b", "/b/file") != second || cache.lookupByPath(testAuthOrigin, AuthProxy, key, "/b/link") != second {
		t.Fatal("expected in-place update")
	}
	for i := 3; i < maxNumRealmEntries; i++ {
		add(strconv.Itoa(i), "/f/")
	}
	// Set explicit tick order, avoiding platform clock resolution assumptions.
	first.lastUseTimeTicks = first.lastUseTimeTicks.Add(-time.Second)
	add("next", "/n/")
	if len(cache.entries) != maxNumRealmEntries || cache.lookup(testAuthOrigin, AuthProxy, "a", AuthSchemeBasic, key) != nil || cache.lookupByPath(testAuthOrigin, AuthProxy, key, "/") != root {
		t.Fatal("expected least-recently-used entry removal")
	}
}

func TestPreemptiveAuthSkipsUsernameComponent(t *testing.T) {
	cache := testAuthCache(testAuthOrigin, "user", "pass")
	for _, raw := range []string{"https://login@proxy.test", "https://:pass@proxy.test"} {
		requestURL := url.NewGURL(raw)
		a := newAuthController(AuthProxy, requestURL, netbase.NetworkAnonymizationKey{}, cache, createDefaultAuthHandlerFactory())
		if !requestURL.HasUsername() || a.selectPreemptiveAuth() {
			t.Errorf("%q used cached credentials, has_username=%v", raw, requestURL.HasUsername())
		}
	}
}

func TestAuthEntryMapOrder(t *testing.T) {
	// Equal last-use times evict the first key in the ordered multimap.
	a, b := netbase.CreateTransient(), netbase.CreateTransient()
	ta, err := a.Token()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := b.Token()
	if err != nil {
		t.Fatal(err)
	}
	if ta.Less(tb) {
		a, b = b, a
	}
	cache := NewAuthCache(true)
	add := func(key netbase.NetworkAnonymizationKey, realm string) *authEntry {
		return cache.Add(testAuthOrigin, AuthServer, realm, AuthSchemeBasic, key, "Basic", testAuthCredentials("u", "p"), "/")
	}
	higher := add(a, "first")
	lower := add(b, "first")
	next := add(b, "second")
	if cache.entries[0].entry != lower || cache.entries[1].entry != next || cache.entries[2].entry != higher {
		t.Fatal("same-origin server entries not ordered by network key and insertion order")
	}
	higher.lastUseTimeTicks = time.Time{}
	lower.lastUseTimeTicks = time.Time{}
	for i := 3; i <= maxNumRealmEntries; i++ {
		add(a, strconv.Itoa(i))
	}
	if cache.lookup(testAuthOrigin, AuthServer, "first", AuthSchemeBasic, b) != nil ||
		cache.lookup(testAuthOrigin, AuthServer, "first", AuthSchemeBasic, a) != higher {
		t.Fatal("wrong entry evicted when both network keys were equally old")
	}
	// The proxy target never keys its entries by the network partition.
	if newEntryMapKey(testAuthOrigin, AuthProxy, a, true) != newEntryMapKey(testAuthOrigin, AuthProxy, b, true) {
		t.Fatal("proxy entries must use the same key across partitions")
	}
}

func TestAuthCacheTickAndWallClocks(t *testing.T) {
	cache := NewAuthCache(false)
	tick, wall := time.Unix(3, 0), time.Unix(1000, 0)
	cache.tickClock = func() time.Time { return tick }
	cache.clock = func() time.Time { return wall }
	var key netbase.NetworkAnonymizationKey
	add := func(realm string) *authEntry {
		return cache.Add(testAuthOrigin, AuthProxy, realm, AuthSchemeBasic, key, "Basic", testAuthCredentials(realm, ""), "/")
	}
	entry := add("old")
	if entry.creationTime != wall || entry.creationTimeTicks != tick || entry.lastUseTimeTicks != tick {
		t.Fatalf("unexpected entry times: %+v", entry)
	}
	tick = tick.Add(time.Microsecond)
	add("evict")
	tick = tick.Add(time.Microsecond)
	wall = wall.Add(-time.Hour)
	if cache.lookup(testAuthOrigin, AuthProxy, "old", AuthSchemeBasic, key) != entry || entry.lastUseTimeTicks != tick || entry.creationTime != time.Unix(1000, 0) {
		t.Fatal("a lookup must only update the monotonic last-use time")
	}
	for i := 2; i <= maxNumRealmEntries; i++ {
		tick = tick.Add(time.Microsecond)
		add(strconv.Itoa(i))
	}
	if cache.lookup(testAuthOrigin, AuthProxy, "old", AuthSchemeBasic, key) != entry || cache.lookup(testAuthOrigin, AuthProxy, "evict", AuthSchemeBasic, key) != nil {
		t.Fatal("wall-clock adjustment affected eviction order")
	}
}
