package pki

import (
	"bytes"
	"crypto/elliptic"
	"strings"
	"testing"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func (t *trace) publicKey(data der.Input) {
	var key *evp.PKey
	ok := ParsePublicKey(data, &key)
	t.flag(ok)
	if !ok {
		return
	}
	t.num(int(key.ID()))
	t.num(key.Size())
	t.num(key.Bits())
	switch key.ID() {
	case evp.KeyRSA:
		rsa := key.Get0RSA()
		t.num(rsa.Bits())
		t.num(rsa.Size())
	case evp.KeyEC:
		// include/openssl/nid.h maps named groups to these curve NIDs.
		nids := map[*ec.Group]int{&ec.P256: 415, &ec.P384: 715, &ec.P521: 716}
		t.num(nids[key.GetECCurveNID()])
		t.num(int(key.GetECPointConvForm()))
	}
	var b bs.CBB
	if !b.Init(128) || !evp.MarshalPublicKey(&b, key) {
		panic("public key marshal failed")
	}
	t.dump(b.Data())
}

func (t *trace) sponge(data der.Input) {
	for config := keccak.SHA3_256; config <= keccak.TurboSHAKE256; config++ {
		size := 345
		if config == keccak.SHA3_256 {
			size = 32
		} else if config == keccak.SHA3_512 {
			size = 64
		}
		out := make([]byte, size)
		var state keccak.State
		state.Init(config)
		for pos := 0; pos < len(data); pos += 71 {
			chunk := data[pos:]
			if len(chunk) > 71 {
				chunk = chunk[:71]
			}
			state.Absorb(chunk)
		}
		if size > 64 {
			state.Squeeze(out[:137])
			state.Squeeze(out[137:])
		} else {
			state.Squeeze(out)
		}
		t.dump(out)
		whole := make([]byte, size)
		keccak.Keccak(whole, data, config)
		if !bytes.Equal(whole, out) {
			panic("streaming Keccak differs from one-shot")
		}
	}
}

func TestPublicKeyReference(t *testing.T) {
	var cases []pkiCase
	add := func(s string) { cases = append(cases, pkiCase{'K', der.Input(s)}) }
	spki := func(alg, params, key string) string { return seq(seq(oid(alg)+params) + tlv(3, "\x00"+key)) }
	mutate := func(s string) {
		add(s)
		for i := 0; i < len(s); i++ {
			b := []byte(s)
			b[i] ^= 0x80
			add(string(b))
			add(s[:i])
		}
		add(s + "\x00")
	}
	const rsa = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"
	const ecKey = "\x2a\x86\x48\xce\x3d\x02\x01"
	const null = "\x05\x00"
	const exponent = "\x01\x00\x01"
	modulus := "\x00" + strings.Repeat("\xff", 64)
	pk := func(n, e string) string { return seq(tlv(2, n) + tlv(2, e)) }
	mutate(spki(rsa, null, pk(modulus, exponent)))
	for _, param := range []string{"", null + null, seq(""), tlv(5, "\x00")} {
		add(spki(rsa, param, pk(modulus, exponent)))
	}
	for _, e := range []string{
		"",
		"\x00",
		"\x01",
		"\x02",
		"\x03",
		"\x04",
		"\xff",
		"\x00\x03",
		"\x01\xff\xff\xff\xff",
		"\x02\x00\x00\x00\x01",
	} {
		add(spki(rsa, null, pk(modulus, e)))
	}
	for _, n := range []string{
		modulus[:64],
		modulus[1:],
		"\x01" + strings.Repeat("\xff", 64),
		"\x01" + strings.Repeat("\xff", 65),
		modulus[:64] + "\xfe",
		"\x00" + strings.Repeat("\xff",
			2048),
		"\x01" + strings.Repeat("\xff",
			2048),
	} {
		add(spki(rsa, null, pk(n, exponent)))
	}
	for _, group := range []ec.Group{ec.P256, ec.P384, ec.P521} {
		g := group.Curve
		point := string(elliptic.Marshal(g, g.Params().Gx, g.Params().Gy))
		compressed := string(elliptic.MarshalCompressed(g, g.Params().Gx, g.Params().Gy))
		mutate(spki(ecKey, oid(group.OID), point))
		mutate(spki(ecKey, oid(group.OID), compressed))
		for _, params := range []string{"", null, seq(""), oid("\x2a"), oid(group.OID) + null} {
			add(spki(ecKey, params, point))
		}
		for _, bad := range []string{"", "\x00", "\x06" + point[1:], "\x02" + strings.Repeat("\xff", len(compressed)-1)} {
			add(spki(ecKey, oid(group.OID), bad))
		}
	}
	for i, alg := range []string{kOidAlgMldsa44, kOidAlgMldsa65, kOidAlgMldsa87} {
		data := make([]byte, 32+320*(4+2*i))
		for j := range data {
			data[j] = byte(j*113 + 17)
		}
		for _, n := range []int{0, 31, 32, len(data) - 1, len(data)} {
			add(spki(alg, "", string(data[:n])))
		}
		add(spki(alg, "", string(data)+"x"))
		add(spki(alg, null, string(data)))
		add(spki(alg, "", strings.Repeat("\xff", len(data))))
		cases = append(cases, pkiCase{'S', data})
	}
	for _, n := range []int{0, 1, 70, 71, 72, 73, 135, 136, 137, 167, 168, 169, 272, 336, 513, 2048} {
		cases = append(cases, pkiCase{'S', bytes.Repeat([]byte{0xa3}, n)})
	}
	comparePKI(t, cases, "3009da902fd0c273f593b890f7724fceb0aec4be28e77121d32d9de7cce99b84")
}
