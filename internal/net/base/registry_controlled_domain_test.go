package base

import "testing"

func TestPermissiveRegistry(t *testing.T) {
	for _, tc := range []struct {
		host               string
		unknown, private   bool
		registry           string
		present, hasDomain bool
	}{
		{"", false, false, "", false, false},
		{"....", false, false, "", true, false},
		{"bad%zz.COM", false, false, "COM", true, true},
		{"bad%zz.city.kawasaki.jp", false, false, "kawasaki.jp", true, true},
		{"bad%zz.a.kawasaki.jp", false, false, "a.kawasaki.jp", true, true},
		{"bad%zz.a.blogspot.com", false, false, "com", true, true},
		{"bad%zz.a.blogspot.com", false, true, "blogspot.com", true, true},
		{"bad%zz.a.unknown", true, false, "unknown", true, true},
		{"bad%zz.a.unknown", false, false, "", true, false},
		{"bad%zz.%2eORG", false, false, "ORG", true, true},
		{"%EF%2E%FF%FE.er", false, false, "", true, false},
		{"%EF%2E%FF%FE.test.er", false, false, "test.er", true, true},
		{"host%2ECoM", false, false, "CoM", true, true},
		// The Naive build does not convert Unicode labels to Punycode.
		{"host。CoM", false, false, "", true, false},
		{"bad%zz.a.公司.cn", false, false, "cn", true, true},
		{"bad%zz.a.xn--55qx5d.cn", false, false, "xn--55qx5d.cn", true, true},
		{"%ff.test.co.uk.", false, false, "co.uk.", true, true},
		{"127.0.0.1", true, false, "1", true, false},
		{"[::1]", true, false, "", true, false},
	} {
		registry, present := doPermissiveGetHostRegistry(tc.host, tc.unknown, tc.private)
		if registry != tc.registry || present != tc.present {
			t.Errorf("permissive registry for %q = %q, %v", tc.host, registry, present)
		}
		if HostHasRegistryControlledDomain(tc.host, tc.unknown, tc.private) != tc.hasDomain {
			t.Errorf("wrong domain status for %+v", tc)
		}
	}
}
