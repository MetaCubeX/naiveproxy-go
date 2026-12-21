package pki

import (
	"bytes"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func (t *trace) policy(data der.Input) {
	c := CreateParsedCertificateFromBuffer(bytes.Clone(data), ParseCertificateOptions{AllowInvalidSerialNumbers: true}, nil)
	t.flag(c != nil)
	if c == nil {
		return
	}
	var errors CertErrors
	t.flag(isSelfIssued(c))
	t.flag(VerifyCertificateIsSelfSigned(c, nil, &errors))
	t.flag(verifySignatureAlgorithmsMatch(c, &errors))
	for _, time := range []der.GeneralizedTime{c.TBS.ValidityNotBefore, c.TBS.ValidityNotAfter, {Year: 2026, Month: 12, Day: 18}} {
		verifyTimeValidity(c, time, &errors)
	}
	var key *evp.PKey
	ok := ParsePublicKey(c.TBS.SPKITLV, &key)
	t.flag(ok)
	for _, mode := range []DigestPolicy{Strong, WeakAllowSha1} {
		delegate := SimplePathBuilderDelegate{3072, mode}
		if c.SignatureAlgorithm != nil {
			t.flag(delegate.IsSignatureAlgorithmAcceptable(*c.SignatureAlgorithm, &errors))
		}
		if ok {
			t.flag(delegate.IsPublicKeyAcceptable(key, &errors))
		}
	}
	t.text(errors.ToDebugString())
	for purpose := AnyEKU; purpose <= C2PAManifest; purpose++ {
		var usage CertErrors
		verifyNoUnconsumedCriticalExtensions(c, &usage, false, purpose)
		verifyNoUnconsumedCriticalExtensions(c, &usage, true, purpose)
		verifyExtendedKeyUsage(c, purpose, &usage, true, false)
		verifyExtendedKeyUsage(c, purpose, &usage, false, true)
		verifyExtendedKeyUsage(c, purpose, &usage, false, false)
		t.text(usage.ToDebugString())
	}
}

func TestCertificateChecksReference(t *testing.T) {
	var cases []pkiCase
	add := func(derBytes string) { cases = append(cases, pkiCase{'D', der.Input(derBytes)}) }
	name := rdn(attr(kTypeCommonNameOid, 12, "sample ca"))
	sig := seq(oid(kOidSha1WithRsaEncryption))
	for _, id := range []string{
		kOidSha1WithRsaEncryption,
		kOidSha1WithRsaSignature,
		kOidSha256WithRsaEncryption,
		kOidEcdsaWithSha1,
		kOidEcdsaWithSha256,
		kOidRsaSsaPss,
		kOidAlgMldsa44,
		kOidAlgMldsa65,
		kOidAlgMldsa87,
		kOidAlgMtcProofDraftPlants04,
		"\x2a",
	} {
		add(fixture("A", name, seq(oid(id)), ""))
	}
	tbs := func(algorithm string) string {
		issuer := seq(name)
		validity := seq(tlv(23, "290101000000Z") + tlv(23, "260101000000Z"))
		return seq(tlv(2, "A") + algorithm + issuer + validity + issuer + seq(""))
	}
	for _, a := range []string{sig, seq(oid(kOidSha1WithRsaSignature)), seq(oid(kOidSha256WithRsaEncryption)), seq("")} {
		for _, b := range []string{sig, seq(oid(kOidSha1WithRsaEncryption) + "\x05\x00"), seq("")} {
			add(seq(tbs(a) + b + tlv(3, "\x00\x01")))
		}
	}
	for _, eku := range []string{"", oid(kAnyEKU), oid(kServerAuth), oid(kClientAuth), oid(kServerAuth) + oid(kClientAuth),
		oid(kCodeSigning) + oid(kOCSPSigning) + oid(kTimeStamping), oid(kRcsMlsClient), oid(kTimeStamping),
		oid(kDocumentSigning), oid(kEmailProtection), oid(kAnyEKU) + oid(kEmailProtection), oid("\x2a")} {
		for _, usage := range []string{"", tlv(3, "\x07\x80"), tlv(3, "\x06\x40"), tlv(3, "\x00\x80")} {
			extensions := ""
			if usage != "" {
				extensions += ext(kKeyUsageOid, true, usage)
			}
			if eku != "" {
				extensions += ext(kExtKeyUsageOid, true, seq(eku))
			}
			add(fixture("A", name, sig, extensions))
			for _, oid := range []string{
				kCtPoisonOid,
				kMSApplicationPoliciesOid,
				kRcsMlsParticipantInformation,
				kRcsMlsAcsParticipantInformation,
				"\x2a",
			} {
				extensions += ext(oid, true, "unknown")
			}
			add(fixture("A", name, sig, extensions))
		}
	}
	for _, q := range []string{kUserNoticeId, "\x2a"} {
		policies := seq(seq(oid("\x2a") + seq(seq(oid(q)+tlv(22, "url")))))
		add(fixture("A", name, sig, ext(kCertificatePoliciesOid, true, policies)))
	}
	add(fixture("A", "", sig, ""))
	comparePKI(t, cases, "32c05737b3e9e10c46db0d9198629afb645d47e23b4a9db9d07d8a4d14064067")
}
