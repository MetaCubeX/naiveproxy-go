package evp

import (
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/mldsa"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

func TestDigestVerifyInitEC(t *testing.T) {
	key := new(PKey)
	key.assignECKey(ECP256.method, &ec.PublicKey{Group: &ec.P256})
	var ctx MDContext
	var pctx *PKeyContext
	for _, md := range []*digest.MD{digest.SHA1(), digest.SHA224(), digest.SHA256(), digest.SHA384(), digest.SHA512()} {
		if !ctx.DigestVerifyInit(&pctx, md, key) || pctx == nil || pctx != ctx.pctx || pctx.ec.md != md || !usesPrehash(pctx) {
			t.Fatalf("EC initialization failed for digest NID %d", md.Type())
		}
		if pctx.SetRSAPadding(rsa.PKCS1PSSPadding) || pctx.SetRSAPSSSaltLen(32) {
			t.Fatal("EC context accepted RSA controls")
		}
	}
	original := ctx
	for _, nid := range []digest.NID{digest.Undef, digest.NIDMD5, digest.NIDSHA512_256, -1} {
		md := digest.GetDigestByNID(nid)
		if ctx.DigestVerifyInit(&pctx, md, key) || pctx != original.pctx || ctx != original {
			t.Fatalf("EC accepted digest NID %d or modified the context on failure", nid)
		}
	}
	for _, bad := range []*PKey{nil, {}, {ameth: ECP256.method}} {
		if ctx.DigestVerifyInit(&pctx, digest.SHA256(), bad) || pctx != original.pctx || ctx != original {
			t.Fatal("missing key succeeded or changed an initialized context")
		}
	}
}

func TestDigestVerifyMessage(t *testing.T) {
	var ctx MDContext
	rsaKey := new(PKey)
	rsaKey.assignRSA(RSA.method, new(rsa.PublicKey))
	if !ctx.DigestVerifyInit(nil, digest.SHA256(), rsaKey) || !ctx.DigestVerifyUpdate([]byte("old data")) {
		t.Fatal("failed to initialize a prehashed context")
	}
	for _, alg := range []*PKeyAlgorithm{MLDSA44, MLDSA65, MLDSA87} {
		key := new(PKey)
		key.set0(alg.method, pkeyData{MLDSA: new(mldsa.PublicKey)})
		if ctx.DigestVerifyInit(nil, digest.SHA256(), key) || !ctx.DigestVerifyInit(nil, nil, key) {
			t.Fatalf("ML-DSA key type %d must use a null digest", alg.method.id)
		}
		if usesPrehash(ctx.pctx) || ctx.hash != (digest.Context{}) || ctx.DigestVerifyUpdate(nil) || ctx.DigestVerifyFinal(nil) {
			t.Fatalf("ML-DSA key type %d exposed prehash operations", alg.method.id)
		}
	}
}

func TestRSAVerifyControls(t *testing.T) {
	key := new(PKey)
	key.assignRSA(RSA.method, new(rsa.PublicKey))
	raw := newPKeyContext(key)
	if raw.SetRSAPadding(rsa.PKCS1PSSPadding) || raw.SetRSAPSSSaltLen(0) || raw.setSignatureMD(digest.SHA256()) {
		t.Fatal("set parameters on a context without an operation")
	}
	if !raw.verifyInit() || !raw.SetRSAPadding(rsa.NoPadding) || raw.setSignatureMD(digest.SHA256()) {
		t.Fatal("raw RSA must reject digest selection")
	}

	var ctx MDContext
	var p *PKeyContext
	if !ctx.DigestVerifyInit(&p, digest.SHA256(), key) || p.rsa.padMode != rsa.PKCS1Padding ||
		p.rsa.saltLen != rsa.PSSSaltLenDigest || p.SetRSAPSSSaltLen(32) {
		t.Fatal("incorrect parameters for default RSA verifier")
	}
	for _, mode := range []rsa.Padding{rsa.NoPadding, rsa.PKCS1OAEPPadding, 99} {
		if p.SetRSAPadding(mode) || p.rsa.padMode != rsa.PKCS1Padding {
			t.Fatalf("accepted padding mode %d with SHA256", mode)
		}
	}
	if !p.SetRSAPadding(rsa.PKCS1PSSPadding) {
		t.Fatal("failed to enable PSS")
	}
	for _, n := range []int{rsa.PSSSaltLenDigest, rsa.PSSSaltLenAuto, 0, 32} {
		if !p.SetRSAPSSSaltLen(n) || p.rsa.saltLen != n || p.SetRSAPSSSaltLen(-3) || p.rsa.saltLen != n {
			t.Fatalf("bad PSS salt length processing at %d", n)
		}
	}
}

func TestRSAControlOperationMasks(t *testing.T) {
	key := new(PKey)
	key.assignRSA(RSA.method, new(rsa.PublicKey))
	p := newPKeyContext(key)
	if p == nil || p.operation != opUndefined {
		t.Fatal("initial operation")
	}
	p.operation = opVerifyRecover
	if p.SetRSAPadding(rsa.PKCS1PSSPadding) || p.SetRSAPSSSaltLen(32) || !p.setSignatureMD(digest.SHA256()) {
		t.Fatal("incorrect verify-recover control mask")
	}
	p.operation = opEncrypt
	if p.setSignatureMD(digest.SHA1()) || p.SetRSAPadding(rsa.PKCS1PSSPadding) {
		t.Fatal("accepted signature control for encryption")
	}
	if !p.verifyInit() || p.operation != opVerify || p.ctrl(KeyEC, opTypeSig, ctrlMD, 0, digest.SHA256()) {
		t.Fatal("incorrect operation or key type")
	}
	if !p.SetRSAPadding(rsa.PKCS1PSSPadding) || !p.SetRSAPSSSaltLen(32) {
		t.Fatal("verify controls")
	}
	p.operation = opVerifyRecover
	if p.SetRSAPSSSaltLen(0) || p.rsa.saltLen != 32 {
		t.Fatal("salt length changed on mismatched operation")
	}
}
