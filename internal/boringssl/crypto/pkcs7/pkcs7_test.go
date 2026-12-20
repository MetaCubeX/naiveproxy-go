package pkcs7

import (
	"bytes"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

func TestGetRawCertificatesRollback(t *testing.T) {
	// SignedData with an empty SEQUENCE followed by an OCTET STRING in the
	// certificates set. Raw extraction checks each outer tag only.
	message := []byte{
		0x30, 28, 0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
		0xa0, 15, 0x30, 13, 0x02, 1, 1, 0x31, 0, 0x30, 0,
		0xa0, 4, 0x30, 0, 0x04, 0,
	}
	var source bs.CBS
	source.Init(message)
	out := make([][]byte, 1, 3)
	out[0] = []byte("prior certificate")
	if GetRawCertificates(&out, &source) {
		t.Fatal("accepted non-certificate member")
	}
	if len(out) != 1 || string(out[0]) != "prior certificate" || out[:cap(out)][1] != nil {
		t.Fatalf("failed to roll back certificate list: %x", out[:cap(out)])
	}

	message[len(message)-2] = 0x30
	source.Init(message)
	if !GetRawCertificates(&out, &source) || source.Len() != 0 || len(out) != 3 ||
		!bytes.Equal(out[1], []byte{0x30, 0}) || !bytes.Equal(out[2], []byte{0x30, 0}) {
		t.Fatalf("failed to append raw certificates: %x", out)
	}
}

func TestHeaderStorage(t *testing.T) {
	// The SignedData still contains a set with a single empty SEQUENCE.
	contents := []byte{
		0x06, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02,
		0xa0, 13, 0x30, 11, 0x02, 1, 1, 0x31, 0, 0x30, 0,
		0xa0, 2, 0x30, 0,
	}
	der := append([]byte{0x30, byte(len(contents))}, contents...)
	ber := append(append([]byte{0x30, 0x80}, contents...), 0, 0)
	var source, signedData bs.CBS
	storage := []byte{1}
	source.Init(der)
	if !parseHeader(&storage, &signedData, &source) || storage != nil || source.Len() != 0 ||
		!signedData.MemEqual([]byte{0xa0, 2, 0x30, 0}) {
		t.Fatal("unexpected copy or cursor for DER")
	}
	source.Init(ber)
	if !parseHeader(&storage, &signedData, &source) || !bytes.Equal(storage, der) ||
		source.Len() != 0 || !signedData.MemEqual([]byte{0xa0, 2, 0x30, 0}) {
		t.Fatal("missing converted DER storage")
	}
	ber[12] = 1 // ContentInfo carries a different content type.
	source.Init(ber)
	if parseHeader(&storage, &signedData, &source) || storage != nil {
		t.Fatal("failed parse retained temporary DER")
	}
}
