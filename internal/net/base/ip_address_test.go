package base

import (
	"bytes"
	"strings"
	"testing"
)

func TestMappedIPv4Routing(t *testing.T) {
	for _, tc := range []struct {
		literal string
		mapped  bool
		public  bool
	}{
		{"::ffff:8.8.8.8", true, true},
		{"::ffff:100.63.255.255", true, true},
		{"::ffff:100.64.0.0", true, false},
		{"::ffff:100.127.255.255", true, false},
		{"::ffff:100.128.0.0", true, true},
		{"::ffff:127.0.0.1", true, false},
		{"::ffff:192.0.2.1", true, false},
		{"::8.8.8.8", false, false},
		{"::ffff:0:8.8.8.8", false, false},
		{"2001:db8::1", false, true},
		{"8.8.8.8", false, true},
	} {
		ip, ok := AssignFromIPLiteral(tc.literal)
		if !ok || isIPv4MappedIPv6(ip) != tc.mapped || isPubliclyRoutable(ip) != tc.public {
			t.Errorf("%s: %x", tc.literal, ip)
		}
		if ok && tc.mapped {
			want, valid := AssignFromIPLiteral(strings.TrimPrefix(tc.literal, "::ffff:"))
			if !valid || !bytes.Equal(convertIPv4MappedIPv6ToIPv4(ip), want) {
				t.Errorf("wrong IPv4 portion for %s", tc.literal)
			}
		}
	}
}
