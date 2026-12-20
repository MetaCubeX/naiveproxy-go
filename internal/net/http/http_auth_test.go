package http

import (
	"sync"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/testutil"
)

func TestChooseBestProxyChallenge(t *testing.T) {
	h := tryToCreate("HTTP/1.1 407 Proxy Authentication Required\r\n" +
		"Proxy-Authenticate: Basic\r\n" +
		"Proxy-Authenticate: Digest nonce=skip, realm=invalid\r\n" +
		"Proxy-Authenticate: Digest nonce=first,domain=\"/x /y\",opaque=a,stale=TRUE,algorithm=SHA-256-sess,userhash=True,qop=\"auth-int, AUTH\"\r\n" +
		"Proxy-Authenticate: Digest nonce=second,algorithm=md5\r\n" +
		"Proxy-Authenticate: NTLM YQ==\r\n\r\n")
	handler := chooseBestChallenge(createDefaultAuthHandlerFactory(), h, base.NetworkAnonymizationKey{}, AuthProxy, testAuthOrigin, nil)
	d, ok := handler.(*authHandlerDigest)
	if !ok || d.nonce != "first" || d.domain != "/x /y" || d.opaque != "a" || !d.stale || d.algorithm != algorithmSHA256Sess || !d.userhash || d.qop != qopAuth {
		t.Fatalf("wrong challenge or properties: %#v", handler)
	}
	h = tryToCreate("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Digest nonce=x\r\nProxy-Authenticate: NTLM\r\n\r\n")
	if _, ok := chooseBestChallenge(createDefaultAuthHandlerFactory(), h, base.NetworkAnonymizationKey{}, AuthProxy, testAuthOrigin, nil).(*authHandlerNTLM); !ok {
		t.Fatal("NTLM should outrank Digest")
	}
	if _, err := createPreemptiveAuthHandlerFromString(createDefaultAuthHandlerFactory(), "NTLM", AuthProxy, base.NetworkAnonymizationKey{}, testAuthOrigin, 2); err != base.ERR_UNSUPPORTED_AUTH_SCHEME {
		t.Fatalf("preemptive NTLM: %v", err)
	}
	if _, err := createAuthHandlerFromString(createDefaultAuthHandlerFactory(), " \t", AuthProxy, base.NetworkAnonymizationKey{}, testAuthOrigin); err != base.ERR_INVALID_RESPONSE {
		t.Fatalf("empty challenge: %v", err)
	}
}

func TestProxyAuthCacheKeyAndCredentials(t *testing.T) {
	c := testAuthCache(testAuthOrigin, "user", "pass")
	creds := testAuthCredentials("user", "pass")
	key := base.NetworkAnonymizationKey{}
	if c.lookupByPath(testAuthOrigin, AuthProxy, key, "/path/sub") == nil ||
		c.lookupByPath(testAuthOrigin, AuthProxy, key, "") != nil ||
		c.lookup(testAuthOrigin, AuthProxy, "", AuthSchemeBasic, key) == nil {
		t.Fatal("wrong enclosing path")
	}
	if c.remove(testAuthOrigin, AuthProxy, "", AuthSchemeDigest, key, creds) ||
		c.remove(testAuthOrigin, AuthProxy, "other", AuthSchemeBasic, key, creds) ||
		c.remove(testAuthOrigin, AuthProxy, "", AuthSchemeBasic, key, testAuthCredentials("user", "wrong")) {
		t.Fatal("removed mismatched cache entry")
	}
	if !c.remove(testAuthOrigin, AuthProxy, "", AuthSchemeBasic, key, creds) ||
		c.remove(testAuthOrigin, AuthProxy, "", AuthSchemeBasic, key, creds) ||
		c.lookupByPath(testAuthOrigin, AuthProxy, key, "/") != nil {
		t.Fatal("expected a single successful removal")
	}
}

func TestConcurrentProxyAuthRejection(t *testing.T) {
	c := testAuthCache(testAuthOrigin, "user", "pass")
	var controllers [16]*authController
	for i := range controllers {
		a := testAuthController(c)
		controllers[i] = a
		if err := a.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"}); err != nil || !a.haveAuth() {
			t.Fatalf("preemptive Basic: %v", err)
		}
	}
	// Concurrent transports deliver their 407 responses to one client queue.
	runner := testutil.NewTaskRunner()
	defer runner.Close()
	var wg sync.WaitGroup
	for i := range controllers {
		wg.Add(1)
		go func(a *authController) {
			defer wg.Done()
			h := tryToCreate("HTTP/1.1 407 Auth\nProxy-Authenticate: Basic realm=\"unsupported\"\nProxy-Authenticate: Basic\n\n")
			runner.Call(func() {
				if err := handleProxyAuthChallenge(a, &responseInfo{headers: h}); err != base.ERR_PROXY_AUTH_REQUESTED || a.haveAuth() {
					t.Errorf("unexpected challenge result: %v", err)
				}
			})
		}(controllers[i])
	}
	wg.Wait()
	if c.lookupByPath(testAuthOrigin, AuthProxy, base.NetworkAnonymizationKey{}, "/") != nil {
		t.Fatal("rejected credentials still cached")
	}
}

func TestProxyAuthRealmConversion(t *testing.T) {
	output := "unchanged"
	if base.ConvertToUTF8AndNormalize("realm", base.CharsetLatin1, &output) || output != "unchanged" {
		t.Fatalf("unexpected charset conversion result %q", output)
	}
	for _, c := range []struct {
		challenge string
		valid     bool
	}{
		{"Basic", true},
		{"Basic x=1", true},
		{"Basic realm=\"\"", false},
		{"Basic Realm=demo", false},
		{"Basic realm=\"\xe9\"", false},
		{"Digest nonce=x", true},
		{"Digest nonce=x,realm=demo", false},
	} {
		tokenizer := tokenizeChallenge(c.challenge)
		realm := "old"
		if ok := parseRealm(tokenizer, &realm); ok != c.valid || realm != "" {
			t.Errorf("ParseRealm(%q) = %v, %q", c.challenge, ok, realm)
		}
		h, err := createAuthHandlerFromString(createDefaultAuthHandlerFactory(), c.challenge, AuthProxy, base.NetworkAnonymizationKey{}, testAuthOrigin)
		if c.valid && (err != nil || h == nil || h.realm() != "") || !c.valid && (err != base.ERR_INVALID_RESPONSE || h != nil) {
			t.Errorf("handler for %q = %#v, %v", c.challenge, h, err)
		}
	}
	// Exercise the comparison separately from the fixed charset converter.
	h := &authHandlerBasic{authHandlerBase{scheme: AuthSchemeBasic, realmValue: "previous"}}
	if got := h.handleAnotherChallengeImpl(tokenizeChallenge("Basic")); got != authorizationResultDifferentRealm {
		t.Fatalf("different realm result = %d", got)
	}
}

func TestProxyAuthChallengeInfo(t *testing.T) {
	for _, tc := range []struct {
		disabled          AuthScheme
		scheme, challenge string
	}{
		{AuthSchemeMax, "ntlm", "nTlM"},
		{AuthSchemeNTLM, "digest", "Digest nonce=abc"},
	} {
		a := testAuthController(NewAuthCache(false))
		if tc.disabled != AuthSchemeMax {
			a.disableAuthScheme(tc.disabled)
		}
		response := responseInfo{headers: tryToCreate("HTTP/1.1 407 Auth\nProxy-Authenticate: Basic\nProxy-Authenticate: Digest nonce=abc\nProxy-Authenticate: nTlM\n\n")}
		if err := handleProxyAuthChallenge(a, &response); err != base.ERR_PROXY_AUTH_REQUESTED {
			t.Fatal(err)
		}
		want := base.AuthChallengeInfo{IsProxy: true, Challenger: testAuthOrigin, Scheme: tc.scheme, Path: "/", Challenge: tc.challenge}
		if response.authChallenge == nil || *response.authChallenge != want || a.authInfo != nil {
			t.Fatalf("moved challenge %+v, expected %+v", response.authChallenge, want)
		}
	}
}

func TestProxyAuthTokenResults(t *testing.T) {
	for _, tc := range []struct {
		result   error
		disabled bool
	}{
		{base.ERR_INVALID_AUTH_CREDENTIALS, false},
		{base.ERR_INVALID_HANDLE, false},
		{base.ERR_MISSING_AUTH_CREDENTIALS, false},
		{base.ERR_UNSUPPORTED_AUTH_SCHEME, true},
		{base.ERR_UNEXPECTED_SECURITY_LIBRARY_STATUS, true},
		{base.ERR_UNDOCUMENTED_SECURITY_LIBRARY_STATUS, true},
		{base.ERR_MISCONFIGURED_AUTH_ENVIRONMENT, true},
	} {
		c := testAuthCache(testAuthOrigin, "u", "p")
		a := testAuthController(c)
		if err := a.maybeGenerateAuthToken(&requestInfo{method: "CONNECT"}); err != nil || a.authToken == "" {
			t.Fatal(err)
		}
		if err := a.handleGenerateTokenResult(tc.result); err != nil || a.authToken != "" || a.handler != nil || !a.identity.invalid || a.disabledSchemes[AuthSchemeBasic] != tc.disabled {
			t.Fatalf("bad handler state for %v", tc.result)
		}
		if stillCached := len(c.entries) != 0; stillCached != tc.disabled {
			t.Fatalf("%v cache present %v", tc.result, stillCached)
		}
	}
}

func TestProxyAuthHandlerRegistry(t *testing.T) {
	r := createDefaultAuthHandlerFactory()
	other := createDefaultAuthHandlerFactory()
	key := base.NetworkAnonymizationKey{}
	create := func(factory authHandlerFactory, challenge string) (authHandler, error) {
		return createAuthHandlerFromString(factory, challenge, AuthProxy, key, testAuthOrigin)
	}
	for _, tc := range []struct {
		challenge string
		scheme    AuthScheme
	}{
		{"bAsIc", AuthSchemeBasic}, {"DIGEST nonce=ok", AuthSchemeDigest}, {"nTLm", AuthSchemeNTLM},
	} {
		h, err := create(r, tc.challenge)
		if err != nil || h == nil || h.authScheme() != tc.scheme {
			t.Fatalf("scheme %q: %#v, %v", tc.challenge, h, err)
		}
	}
	// IsSchemeAllowed compares the already lowercased token. The
	// registry itself normalizes keys independently.
	if r.isSchemeAllowed("Basic") || !r.isSchemeAllowed("basic") || r.getSchemeFactory("BASIC") == nil {
		t.Fatal("incorrect case handling in the registry")
	}
	r.registerSchemeFactory("BASIC", nil)
	if h, err := create(r, "Basic"); h != nil || err != base.ERR_UNSUPPORTED_AUTH_SCHEME {
		t.Fatalf("unregistered basic handler: %#v, %v", h, err)
	}
	if h, err := create(other, "Basic"); h == nil || err != nil {
		t.Fatalf("registry of a separate request context changed: %#v, %v", h, err)
	}
	r.registerSchemeFactory("Basic", new(authHandlerBasicFactory))
	if h, err := create(r, "bASIC"); h == nil || err != nil {
		t.Fatalf("re-registered basic handler: %#v, %v", h, err)
	}
	r.registerSchemeFactory("mock", new(authHandlerBasicFactory))
	if h, err := create(r, "Mock"); h != nil || err != base.ERR_UNSUPPORTED_AUTH_SCHEME {
		t.Fatalf("unlisted scheme dispatched: %#v, %v", h, err)
	}
	preemptive, err := createPreemptiveAuthHandlerFromString(r, "Digest nonce=test", AuthProxy, key, testAuthOrigin, 23)
	if err != nil || preemptive.(*authHandlerDigest).nonceCount != 23 {
		t.Fatalf("Digest nonce count lost: %#v, %v", preemptive, err)
	}
}
