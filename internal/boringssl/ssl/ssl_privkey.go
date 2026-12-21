// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_privkey.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"sort"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

const signRSAPKCS1MD5SHA1 uint16 = 0xff01

const (
	SignRSAPKCS1SHA1     uint16 = 0x0201
	SignRSAPKCS1SHA256   uint16 = 0x0401
	SignRSAPKCS1SHA384   uint16 = 0x0501
	SignRSAPKCS1SHA512   uint16 = 0x0601
	SignECDSAP256SHA256  uint16 = 0x0403
	SignECDSAP384SHA384  uint16 = 0x0503
	SignECDSAP521SHA512  uint16 = 0x0603
	SignRSAPSSRSAESHA256 uint16 = 0x0804
	SignRSAPSSRSAESHA384 uint16 = 0x0805
	SignRSAPSSRSAESHA512 uint16 = 0x0806
	SignMLDSA44          uint16 = 0x0904
	SignMLDSA65          uint16 = 0x0905
	SignMLDSA87          uint16 = 0x0906
)

type signatureAlgorithm struct {
	sigalg                     uint16
	keyType                    evp.KeyID
	curve                      *ec.Group
	digestFunc                 func() *digest.MD
	isRSAPSS, tls12OK, tls13OK bool
}

// kSignatureAlgorithms restricted to the algorithms enabled by the two
// client contexts. Neither advertises Ed25519 or legacy client signatures.
var signatureAlgorithms = [...]signatureAlgorithm{
	{SignRSAPKCS1SHA1, evp.KeyRSA, nil, digest.SHA1, false, true, false},
	{SignRSAPKCS1SHA256, evp.KeyRSA, nil, digest.SHA256, false, true, false},
	{SignRSAPKCS1SHA384, evp.KeyRSA, nil, digest.SHA384, false, true, false},
	{SignRSAPKCS1SHA512, evp.KeyRSA, nil, digest.SHA512, false, true, false},
	{SignRSAPSSRSAESHA256, evp.KeyRSA, nil, digest.SHA256, true, true, true},
	{SignRSAPSSRSAESHA384, evp.KeyRSA, nil, digest.SHA384, true, true, true},
	{SignRSAPSSRSAESHA512, evp.KeyRSA, nil, digest.SHA512, true, true, true},
	{SignECDSAP256SHA256, evp.KeyEC, &ec.P256, digest.SHA256, false, true, true},
	{SignECDSAP384SHA384, evp.KeyEC, &ec.P384, digest.SHA384, false, true, true},
	{SignECDSAP521SHA512, evp.KeyEC, &ec.P521, digest.SHA512, false, true, true},
	{SignMLDSA44, evp.KeyMLDSA44, nil, nil, false, false, true},
	{SignMLDSA65, evp.KeyMLDSA65, nil, nil, false, false, true},
	{SignMLDSA87, evp.KeyMLDSA87, nil, nil, false, false, true},
}

func getSignatureAlgorithm(id uint16) *signatureAlgorithm {
	for i := range signatureAlgorithms {
		if signatureAlgorithms[i].sigalg == id {
			return &signatureAlgorithms[i]
		}
	}
	return nil
}

func parsePeerSubjectPublicKeyInfo(spki []byte) *evp.PKey {
	return evp.PKeyFromSubjectPublicKeyInfo(spki, []*evp.PKeyAlgorithm{
		evp.RSA, evp.ECP256, evp.ECP384, evp.ECP521, evp.Ed25519, evp.MLDSA44, evp.MLDSA65, evp.MLDSA87,
	})
}

func pkeySupportsAlgorithm(version uint16, key *evp.PKey, id uint16) bool {
	alg := getSignatureAlgorithm(id)
	if alg == nil || key == nil || key.ID() != alg.keyType {
		return false
	}
	if alg.isRSAPSS && key.Size() < 2*digest.Size(alg.digestFunc())+2 {
		return false
	}
	if version >= TLS13 {
		if !alg.tls13OK {
			return false
		}
		if alg.keyType == evp.KeyEC && (alg.curve == nil || key.GetECCurveNID() != alg.curve) {
			return false
		}
	} else if !alg.tls12OK {
		return false
	}
	return true
}

func setupCtx(version uint16, ctx *evp.MDContext, key *evp.PKey, id uint16) bool {
	if !pkeySupportsAlgorithm(version, key, id) {
		return false
	}
	alg := getSignatureAlgorithm(id)
	var md *digest.MD
	if alg.digestFunc != nil {
		md = alg.digestFunc()
	}
	var pctx *evp.PKeyContext
	if !ctx.DigestVerifyInit(&pctx, md, key) {
		return false
	}
	if alg.isRSAPSS {
		if !pctx.SetRSAPadding(rsa.PKCS1PSSPadding) ||
			!pctx.SetRSAPSSSaltLen(rsa.PSSSaltLenDigest) {
			return false
		}
	}
	return true
}

func publicKeyVerify(version uint16, signature []byte, id uint16, key *evp.PKey, in []byte) bool {
	var ctx evp.MDContext
	if !setupCtx(version, &ctx, key, id) {
		return false
	}
	return ctx.DigestVerify(signature, in)
}

func sigAlgsUnique(in []uint16) error {
	if len(in) < 2 {
		return nil
	}
	sigAlgs := append([]uint16(nil), in...)
	sort.Slice(sigAlgs, func(i, j int) bool { return sigAlgs[i] < sigAlgs[j] })
	for i := 1; i < len(sigAlgs); i++ {
		if sigAlgs[i-1] == sigAlgs[i] {
			return SSL_R_DUPLICATE_SIGNATURE_ALGORITHM
		}
	}
	return nil
}

func setSigAlgPrefs(out *[]uint16, prefs []uint16) error {
	if err := sigAlgsUnique(prefs); err != nil {
		return err
	}
	filtered := make([]uint16, 0, len(prefs))
	for _, pref := range prefs {
		if pref == signRSAPKCS1MD5SHA1 {
			continue
		}
		if getSignatureAlgorithm(pref) == nil {
			return SSL_R_INVALID_SIGNATURE_ALGORITHM
		}
		filtered = append(filtered, pref)
	}
	if len(prefs) > 0 && len(filtered) == 0 {
		return SSL_R_INVALID_SIGNATURE_ALGORITHM
	}
	*out = filtered
	return nil
}

func (cfg *Config) SetVerifyAlgorithmPrefs(prefs []uint16) error {
	if cfg == nil {
		return ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED
	}
	return setSigAlgPrefs(&cfg.VerifySigAlgs, prefs)
}
