package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

var (
	testAES128   = ssl.GetCipherByValue(0x1301)
	testAES256   = ssl.GetCipherByValue(0x1302)
	testChaCha20 = ssl.GetCipherByValue(0x1303)
)

// RFC 9001 A.1, A.2, A.3, A.4, A.5.
func TestInitialObfuscators(t *testing.T) {
	cid := connectionID(unhex(t, "8394c8f03e515708"))
	enc, dec, err := createInitialObfuscators(IsClient, cid)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(enc.iv[:]); got != "fa044b2f42a3fd3b46fb255c" {
		t.Fatalf("client IV %s", got)
	}
	if got := hex.EncodeToString(dec.iv[:]); got != "0ac1493ca1905853b0bba03e" {
		t.Fatalf("server IV %s", got)
	}
	serverEnc, serverDec, err := createInitialObfuscators(IsServer, cid)
	if err != nil || serverDec.iv != enc.iv || serverEnc.iv != dec.iv {
		t.Fatal("server Initial keys do not reverse the client directions", err)
	}
	hp, ok := enc.generateHeaderProtectionMask(unhex(t, "d1b1c98dd7689fb8ec11d242b123dc9b"))
	if !ok || hex.EncodeToString(hp[:5]) != "437b9aec36" {
		t.Fatalf("client mask %x", hp)
	}
	h := unhex(t, "c1000000010008f067a5502a4262b50040750001")
	c := unhex(t, "5a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f"+
		"5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73"+
		"cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850"+
		"abbdca3d20398c276456cbc42158407dd074ee")
	hp, ok = dec.generateHeaderProtectionMask(c[2:18])
	if !ok || hex.EncodeToString(hp[:5]) != "2ec0d8356a" {
		t.Fatalf("server mask %x", hp)
	}
	expected := unhex(t, "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739"+
		"88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94"+
		"0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304")
	if p, ok := dec.decryptPacket(1, h, c, make([]byte, len(c))); !ok || !bytes.Equal(p, expected) {
		t.Fatalf("server decrypt %x", p)
	}
	retry := unhex(t, "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba")
	if !validateRetryIntegrityTag(cid, retry[:len(retry)-16], retry[len(retry)-16:]) {
		t.Fatal("retry")
	}
	retry[4] ^= 2
	if validateRetryIntegrityTag(cid, retry[:len(retry)-16], retry[len(retry)-16:]) {
		t.Fatal("bad retry")
	}
}
func TestChaCha20Packet(t *testing.T) {
	secret := unhex(t, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b")
	c, err := testCrypter(testChaCha20, secret)
	if err != nil {
		t.Fatal(err)
	}
	if got := hex.EncodeToString(c.iv[:]); got != "e0459b3474bdd0e44a41c144" {
		t.Fatalf("IV %s", got)
	}
	next := generateNextKeyPhaseSecret(digest.SHA256(), secret)
	if got := hex.EncodeToString(next); got != "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9" {
		t.Fatalf("next %s", got)
	}
	ad := unhex(t, "4200bff4")
	out, ok := c.encryptPacket(654360564, ad, []byte{1}, make([]byte, 17))
	if !ok || hex.EncodeToString(out) != "655e5cd55c41f69080575d7999c25a5bfb" {
		t.Fatalf("encrypted %x", out)
	}
	hp, ok := c.generateHeaderProtectionMask(out[1:])
	if !ok || hex.EncodeToString(hp[:5]) != "aefefe7d03" {
		t.Fatalf("mask %x", hp)
	}
	if p, ok := c.decryptPacket(654360564, ad, out, make([]byte, 1)); !ok || !bytes.Equal(p, []byte{1}) {
		t.Fatal("decrypt")
	}
}
func TestPacketCrypto(t *testing.T) {
	for _, suite := range []*ssl.Cipher{testAES128, testAES256, testChaCha20} {
		n := 32
		if suite == testAES256 {
			n = 48
		}
		secret := bytes.Repeat([]byte{1}, n)
		c, err := testCrypter(suite, secret)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := testCrypter(suite, secret[:n-1]); err == nil {
			t.Fatal("invalid secret")
		}
		msg := bytes.Repeat([]byte("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), 39)
		in := sha256.Sum256(msg)
		for _, pn := range []uint64{0, 1, 1<<32 + 1, 1<<62 - 1} {
			encrypted, ok := c.encryptPacket(pn, in[:], msg, make([]byte, len(msg)+16))
			if !ok {
				t.Fatal("encrypt")
			}
			if _, ok := c.decryptPacket(pn^1, in[:], encrypted, make([]byte, len(msg))); ok {
				t.Fatal("wrong pn")
			}
			if p, ok := c.decryptPacket(pn, in[:], encrypted, make([]byte, len(msg))); !ok || !bytes.Equal(p, msg) {
				t.Fatal("decrypt")
			}
		}
	}
}
func testCrypter(suite *ssl.Cipher, secret []byte) (*quicCrypter, error) {
	c, err := createFromCipherSuite(suite.ID())
	if err != nil {
		return nil, err
	}
	if err := initializeCrypterSecrets(suite.HandshakeDigest(), secret, c); err != nil {
		return nil, err
	}
	return c, nil
}

func TestPacketCryptoBoundaries(t *testing.T) {
	if _, err := createFromCipherSuite(0xffff); err == nil {
		t.Fatal("accepted unsupported suite")
	}
	if hkdfExpandLabel(digest.SHA256(), []byte{1}, "elevenbytes", 16) != nil {
		t.Fatal("overlong HKDF label")
	}
	for _, suite := range []*ssl.Cipher{testAES128, testAES256, testChaCha20} {
		c, err := createFromCipherSuite(suite.ID())
		if err != nil {
			t.Fatal(err)
		}
		secret := make([]byte, digest.Size(suite.HandshakeDigest()))
		if err = initializeCrypterSecrets(suite.HandshakeDigest(), secret, c); err != nil {
			t.Fatal(err)
		}
		if c.setKey(make([]byte, c.getKeySize()-1)) == nil || c.setHeaderProtectionKey(make([]byte, c.getKeySize()+1)) == nil || c.setIV(make([]byte, len(c.iv)-1)) {
			t.Fatal("incorrect key length accepted")
		}
		if c.maxPlaintextSize(15) != 0 || c.maxPlaintextSize(16) != 0 || c.maxPlaintextSize(17) != 1 {
			t.Fatal("max plaintext")
		}
		if _, ok := c.generateHeaderProtectionMask(make([]byte, hpSampleLen+1)); ok {
			t.Fatal("oversized sample")
		}
		reader := newReader(make([]byte, hpSampleLen-1))
		if _, ok := c.readHeaderProtectionMask(&reader); ok {
			t.Fatal("short sample")
		}
		reader = newReader(make([]byte, hpSampleLen+1))
		if _, ok := c.readHeaderProtectionMask(&reader); !ok || reader.BytesRemaining() != 1 {
			t.Fatal("wrong sample read length")
		}
		var output [32]byte
		if _, ok := c.encryptPacket(1, nil, []byte{0}, output[:16]); ok {
			t.Fatal("short output on encrypt")
		}
		ciphertext, ok := c.encryptPacket(1, nil, []byte{0}, output[:])
		if !ok || len(ciphertext) != 17 {
			t.Fatal("returned ciphertext length")
		}
		if _, ok := c.decryptPacket(1, nil, ciphertext, nil); ok {
			t.Fatal("short output on decrypt")
		}
		if _, ok := c.decryptPacket(1, nil, ciphertext[:15], nil); ok {
			t.Fatal("short ciphertext")
		}
		if plain, ok := c.decryptPacket(1, nil, ciphertext, ciphertext[:1]); !ok || len(plain) != 1 || plain[0] != 0 {
			t.Fatal("in-place decrypt")
		}
	}
}
