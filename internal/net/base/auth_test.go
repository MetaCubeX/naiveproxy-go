package base

import (
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

func testAuthCredentials(user, password string) AuthCredentials {
	return NewAuthCredentials(base.UTF8ToUTF16(user), base.UTF8ToUTF16(password))
}

func TestAuthCredentials(t *testing.T) {
	var c AuthCredentials
	if !c.Empty() || !c.Equals(testAuthCredentials("", "")) {
		t.Fatal("expected empty credentials")
	}
	for _, tc := range [][2]string{{"名", ""}, {"", "%40"}, {"a%20", "🔑"}} {
		c.Set(base.UTF8ToUTF16(tc[0]), base.UTF8ToUTF16(tc[1]))
		if c.Empty() || !c.Equals(testAuthCredentials(tc[0], tc[1])) || base.UTF16ToUTF8(c.Username()) != tc[0] || base.UTF16ToUTF8(c.Password()) != tc[1] {
			t.Fatalf("changed credentials for %q", tc)
		}
		if c.Equals(testAuthCredentials(tc[0]+"1", tc[1])) || c.Equals(testAuthCredentials(tc[0], tc[1]+"1")) {
			t.Fatal("compared only one field")
		}
	}
}

func TestAuthChallengeInfoMatchesExceptPath(t *testing.T) {
	a := AuthChallengeInfo{true, url.SchemeHostPort{Scheme: "https", Host: "proxy.test", Port: 443}, "basic", "", "Basic", "/one"}
	b := a
	b.Path = "/two"
	if !a.MatchesExceptPath(b) {
		t.Fatal("path changed match")
	}
	for _, change := range []func(*AuthChallengeInfo){
		func(c *AuthChallengeInfo) { c.IsProxy = false },
		func(c *AuthChallengeInfo) { c.Challenger.Port++ },
		func(c *AuthChallengeInfo) { c.Scheme = "digest" },
		func(c *AuthChallengeInfo) { c.Realm = "example" },
		func(c *AuthChallengeInfo) { c.Challenge = "basic" },
	} {
		b = a
		change(&b)
		if a.MatchesExceptPath(b) {
			t.Errorf("unexpected match %#v", b)
		}
	}
}
