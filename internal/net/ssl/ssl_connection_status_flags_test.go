package ssl

import (
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

func TestSSLConnectionStatus(t *testing.T) {
	for version := ConnectionVersionTLS1; version <= ConnectionVersionQUIC; version++ {
		for suite := 0; suite <= 0xffff; suite++ {
			status := -1
			ConnectionStatusSetCipherSuite(uint16(suite), &status)
			if status != ^0xffff|suite {
				t.Fatalf("cipher overwrite changed other fields: %#x", status)
			}
			ConnectionStatusSetVersion(version, &status)
			if status != ^0x70ffff|int(version)<<20|suite ||
				ConnectionStatusToVersion(status) != version ||
				ConnectionStatusToCipherSuite(status) != uint16(suite) {
				t.Fatalf("status for version %d, suite %#x: %#x", version, suite, status)
			}
		}
	}
}

func TestGetSSLInfoBeforePeerCertificate(t *testing.T) {
	c := &Conn{}
	info := Info{ConnectionStatus: -1, HandshakeType: HandshakeResume, EncryptedClientHello: true}
	info.PublicKeyHashes = [][32]byte{{1}}
	if c.GetSSLInfo(&info) || !reflect.DeepEqual(info, Info{CTPolicyCompliance: cert.CTPolicyComplianceDetailsNotAvailable}) {
		t.Fatal("GetSSLInfo must reset its result and report no certificate")
	}
}
