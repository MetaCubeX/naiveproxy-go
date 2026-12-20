package url

import "testing"

func TestGURL(t *testing.T) {
	page := NewGURL("https://proxy.test:8443/")
	cases := map[string]string{
		"":                               "https://proxy.test:8443/",
		"a/b/../c?d#z":                   "https://proxy.test:8443/a/c?d#z",
		"../%2E/../ab/c/%2e./x%2Ejs;v=4": "https://proxy.test:8443/ab/x%2Ejs;v=4",
		" HTTPs:js/a b.js?c=中文+'#end":    "https://proxy.test:8443/js/a%20b.js?c=%E4%B8%AD%E6%96%87+%27#end",
		"\\\\EXAMPLE.TEST\\q\\img.png":   "https://example.test/q/img.png",
		"http://a:b@%50rOxy.Test:08443/": "http://a:b@proxy.test:8443/",
		"//[::1]:444/test?":              "https://[::1]:444/test?",
		"//x..3/a":                       "", "//坏.example/a": "", "//name:65536/": "",
		"?a\nb\rc\td":                     "https://proxy.test:8443/?abcd",
		"http:127.1":                      "http://127.0.0.1/",
		"//a:b@bad.test@EXAMPLE:443/%a%z": "https://a:b%40bad.test@example/%a%z",
	}
	for s, want := range cases {
		u := page.Resolve(s)
		if ok := u.IsValid(); ok != (want != "") || ok && u.Spec() != want {
			t.Errorf("%q: %+v %v, want %q", s, u, ok, want)
		}
	}
	if u := page.Resolve("a;b/dir/a.js;v.2.0?c#d"); !u.IsValid() || u.ExtractFileName() != "a.js" {
		t.Fatal(u)
	}
}

func TestResolveComponents(t *testing.T) {
	baseURL := NewGURL("https://[::1]:443/a/b/index.html?old#ref")
	if !baseURL.IsValid() {
		t.Fatal("invalid base")
	}
	for input, want := range map[string]string{
		"#?x":            "/a/b/index.html?old#?x",
		"?":              "/a/b/index.html?",
		"?x?#f":          "/a/b/index.html?x?#f",
		"HTTPS:../asset": "/a/asset",
		"//[::1]:/":      "/",
		"\t\n":           "/a/b/index.html?old",
	} {
		got := baseURL.Resolve(input)
		if ok := got.IsValid(); !ok || got.Spec() != "https://[::1]"+want {
			t.Errorf("resolve %q: %q, %v", input, got.Spec(), ok)
		}
	}
	if (GURL{}).Resolve("https://valid.test/").IsValid() {
		t.Error("Resolve accepted an invalid base")
	}
}

func TestPathForRequestPiece(t *testing.T) {
	// A default GURL has neither a query nor a fragment.
	for _, u := range []GURL{{}, NewGURL(""), NewGURL("https://proxy.test/").Resolve("//bad:65536")} {
		if u.IsValid() || u.HasQuery() || u.HasRef() || u.PathForRequestPiece() != "" {
			t.Errorf("expected an empty URL, got %+v", u)
		}
	}
	for input, want := range map[string]string{
		"https://proxy.test/a?":    "/a?",
		"https://proxy.test/a#":    "/a",
		"https://proxy.test/a?#":   "/a?",
		"https://proxy.test/a?x#y": "/a?x",
	} {
		if got := NewGURL(input).PathForRequestPiece(); got != want {
			t.Errorf("%q returned %q, want %q", input, got, want)
		}
	}
}

func TestComponentViews(t *testing.T) {
	for _, tc := range []struct {
		comp Component
		want string
	}{
		{Component{1, 1}, "b"},
		{Component{1, 0}, ""},
		{Component{1, 4}, "bc"},
		{Component{3, 2}, ""},
	} {
		if got := tc.comp.AsViewOn("abc"); got != tc.want {
			t.Errorf("AsViewOn(%v) = %q, want %q", tc.comp, got, tc.want)
		}
		if got := tc.comp.maybeAsViewOn("abc"); got == nil || *got != tc.want {
			t.Errorf("maybeAsViewOn(%v) = %v, want %q", tc.comp, got, tc.want)
		}
	}
	if got := (Component{0, -1}).maybeAsViewOn("abc"); got != nil {
		t.Errorf("missing component has a view of %q", *got)
	}
}

func TestReferrerComponents(t *testing.T) {
	for raw, want := range map[string]string{
		"https://user:p@EXAMPLE.test/?#frag": "https://example.test/?",
		"http://example.test/#":              "http://example.test/",
		"https://example.test/?q":            "https://example.test/?q",
		"quic://user@example.test/":          "",
		"noscheme":                           "",
	} {
		if got := NewGURL(raw).GetAsReferrer().Spec(); got != want {
			t.Errorf("GetAsReferrer(%q) = %q, want %q", raw, got, want)
		}
	}
}
