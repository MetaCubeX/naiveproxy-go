package pki

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type traceCache struct {
	t     *trace
	saved string
	value CacheValue
}

func (c *traceCache) Store(key string, value CacheValue) {
	c.t.num(1)
	c.t.text(key)
	c.t.num(int(value))
	c.saved, c.value = key, value
}

func (c *traceCache) Check(key string) CacheValue {
	c.t.num(2)
	c.t.text(key)
	if key == c.saved {
		return c.value
	}
	return CacheUnknown
}

func (t *trace) verify(data der.Input) bool {
	var c, spki, sig bs.CBS
	c.Init(data)
	var alg, unused byte
	if !c.GetU8(&alg) || !c.GetU8(&unused) || !c.GetU16LengthPrefixed(&spki) || !c.GetU16LengthPrefixed(&sig) {
		panic("bad signature fixture")
	}
	bits := der.NewBitString(sig.Data(), unused)
	cache := &traceCache{t: t}
	var ok bool
	for i := 0; i < 2; i++ {
		ok = VerifySignedDataWithSPKI(SignatureAlgorithm(alg), c.Data(), bits, spki.Data(), cache)
		t.flag(ok)
	}
	return ok
}

func signatureCase(alg SignatureAlgorithm, spki, sig, msg []byte) pkiCase {
	var b bs.CBB
	var key, value bs.CBB
	if !b.Init(0) || !b.AddU8(byte(alg)) || !b.AddU8(0) ||
		!b.AddU16LengthPrefixed(&key) || !key.AddBytes(spki) ||
		!b.AddU16LengthPrefixed(&value) || !value.AddBytes(sig) || !b.AddBytes(msg) || !b.Flush() {
		panic("signature fixture overflow")
	}
	return pkiCase{'V', b.Data()}
}

func TestSignatureReference(t *testing.T) {
	raw, err := os.ReadFile("testdata/signatures.txt")
	if err != nil {
		t.Fatal(err)
	}
	var cases []pkiCase
	count := 0
	for i, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		data, err := hex.DecodeString(strings.TrimSuffix(strings.TrimSpace(line[1:]), ";"))
		if err != nil {
			t.Fatal(err)
		}
		valid := line[0] == '+'
		var tr trace
		if tr.verify(data) != valid {
			t.Errorf("fixture %d alg=%d expected valid=%t", i, data[0], valid)
		}
		cases = append(cases, pkiCase{'V', data})
		if !valid {
			continue
		}
		count++
		keyLen := int(binary.BigEndian.Uint16(data[2:]))
		sigStart := 6 + keyLen
		sigEnd := sigStart + int(binary.BigEndian.Uint16(data[sigStart-2:]))
		for _, pos := range []int{4, 4 + keyLen - 1, sigStart, sigStart + 1, (sigStart + sigEnd) / 2, sigEnd - 1, sigEnd, len(data) - 1} {
			b := bytes.Clone(data)
			b[pos] ^= 1
			cases = append(cases, pkiCase{'V', b})
		}
		b := bytes.Clone(data)
		b[1] = 1
		b[sigEnd-1] &= 0xfe
		cases = append(cases, pkiCase{'V', b})
		for alg := RsaPkcs1Sha1; alg <= Mldsa87; alg++ {
			b := bytes.Clone(data)
			b[0] = byte(alg)
			cases = append(cases, pkiCase{'V', b})
		}
		for _, n := range []int{0, 1, sigEnd - sigStart - 1} {
			cases = append(cases, signatureCase(SignatureAlgorithm(data[0]), data[4:4+keyLen], data[sigStart:sigStart+n], data[sigEnd:]))
		}
	}
	if count != 22 || len(cases) != 619 {
		t.Fatalf("incomplete fixtures %d / %d", count, len(cases))
	}
	// C++ hashes the native representation of length and version. The second
	// baseline uses byte-swapped integer inputs in both test processes.
	want := "f28e173aea2f92355e165c486b0d8bda018b0db4733ec15eac3c5cc2512b546f"
	if mem.NativeByteOrder() == binary.BigEndian {
		want = "0aeed96754f774ee12736d25e6c3525a85e31199356e96faa7fe9e416ee67112"
	}
	comparePKI(t, cases, want)
}
