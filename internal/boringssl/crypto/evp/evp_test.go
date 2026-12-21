package evp

import (
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

func TestPKeyQueries(t *testing.T) {
	for _, key := range []*PKey{nil, {}, {ameth: new(pkeyASN1Method)}} {
		if key.Size() != 0 || key.Bits() != 0 {
			t.Fatal("missing key or size callback")
		}
	}
	for _, key := range []*PKey{
		{}, {ameth: ECP256.method},
		{ameth: ECP256.method, pkeyData: pkeyData{EC: new(ec.PublicKey)}},
	} {
		if key.GetECCurveNID() != nil || key.GetECPointConvForm() != 0 || key.Get0RSA() != nil {
			t.Fatal("empty key returned parameters")
		}
	}
	key := &PKey{ameth: Ed25519.method, pkeyData: pkeyData{
		RSA: new(rsa.PublicKey),
		EC:  &ec.PublicKey{Group: &ec.P256, ConvForm: ec.PointConversionUncompressed},
	}}
	if key.GetECCurveNID() != nil || key.GetECPointConvForm() != 0 || key.Get0RSA() != nil {
		t.Fatal("accessor ignored the active key type")
	}
}

func TestPKeyMethodTables(t *testing.T) {
	if ECP256.method != ECP384.method || ECP256.method != ECP521.method {
		t.Fatal("named curves should use the same ASN.1 method")
	}
	for _, alg := range []*PKeyAlgorithm{RSA, ECP256, ECP384, ECP521, MLDSA44, MLDSA65, MLDSA87} {
		if alg.method.pkeyMethod == nil || alg.method.pkeyMethod.pkeyID != alg.method.id {
			t.Fatalf("unexpected operation method for type %d", alg.method.id)
		}
	}
	var key PKey
	pub := new(rsa.PublicKey)
	if !key.assignRSA(RSA.method, pub) || key.Get0RSA() != pub {
		t.Fatal("assigning RSA key failed")
	}
	ctx := newPKeyContext(&key)
	if ctx == nil || !ctx.verifyInit() {
		t.Fatal("creating RSA verifier failed")
	}
	if key.assignECKey(ECP256.method, nil) || key.Get0RSA() != pub {
		t.Fatal("nil EC key replaced RSA key")
	}
	if !key.assignECKey(ECP256.method, &ec.PublicKey{Group: &ec.P256}) ||
		key.assignRSA(RSA.method, nil) || key.RSA != nil || key.GetECCurveNID() != &ec.P256 {
		t.Fatal("replacing RSA key with EC key failed")
	}
	// Control dispatch consults the operation method selected when the
	// context was created, even after the key object is reassigned.
	if !ctx.SetRSAPadding(rsa.PKCS1PSSPadding) || !ctx.ctrl(KeyRSA, opVerify, ctrlRSAPSSSaltLen, 32, nil) ||
		ctx.ctrl(KeyEC, opVerify, ctrlRSAPSSSaltLen, 32, nil) {
		t.Fatal("control dispatch used current key instead of operation method")
	}
}
