// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/cert_verify_proc.cc in NaiveProxy v154.0.8037.49-5.

// Package cert applies Chromium certificate and trust policies to the proxy
// endpoint.
package cert

import (
	"context"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

const (
	procVerifyRevCheckingEnabled              uint32 = 1 << 0
	procVerifyRevCheckingRequiredLocalAnchors uint32 = 1 << 1
	procVerifyDisableNetworkFetches           uint32 = 1 << 2
)

func isWeakKey(keyType publicKeyType, sizeBits int) bool {
	switch keyType {
	case publicKeyTypeRSA:
		return sizeBits < 1024
	default:
		return false
	}
}

func examinePublicKeys(cert *X509Certificate) bool {
	weakKey := false
	for _, buf := range cert.CertBuffers {
		sizeBits, keyType := getPublicKeyInfo(buf)
		if !weakKey && isWeakKey(keyType, sizeBits) {
			weakKey = true
		}
	}
	return weakKey
}

func bestEffortCheckOCSP(raw []byte, cert *X509Certificate, now func() time.Time, result *pki.OCSPVerifyResult) {
	if len(raw) == 0 {
		*result = pki.OCSPVerifyResult{ResponseStatus: pki.OCSPMissing, RevocationStatus: pki.OCSPUnknown}
		return
	}
	certDER := cert.CertBuffers[0]
	var issuerDER []byte
	if len(cert.CertBuffers) == 1 {
		if isSelfSigned(certDER) {
			issuerDER = certDER
		} else {
			*result = pki.OCSPVerifyResult{RevocationStatus: pki.OCSPUnknown}
			return
		}
	} else {
		issuerDER = cert.CertBuffers[1]
	}
	maxAge := maxRevocationLeafUpdateAge
	result.RevocationStatus = pki.CheckOCSPWithDER(raw, certDER, issuerDER,
		now().Unix(), &maxAge, &result.ResponseStatus)
}

func inspectSignatureAlgorithmForCert(cert der.Input) bool {
	var certSequence, tbsSequence der.Input
	if !extractSignatureAlgorithmsFromDERCert(cert, &certSequence, &tbsSequence) {
		return false
	}
	certAlgorithm, certOK := pki.ParseSignatureAlgorithm(certSequence)
	tbsAlgorithm, tbsOK := pki.ParseSignatureAlgorithm(tbsSequence)
	if !certOK || !tbsOK || certAlgorithm != tbsAlgorithm {
		return false
	}
	if certAlgorithm == pki.RsaPkcs1Sha1 || certAlgorithm == pki.EcdsaSha1 {
		return false
	}
	return true
}

func inspectSignatureAlgorithmsInChain(cert *X509Certificate) bool {
	if len(cert.CertBuffers) == 1 {
		return true
	}
	for _, buf := range cert.CertBuffers[:len(cert.CertBuffers)-1] {
		if !inspectSignatureAlgorithmForCert(buf) {
			return false
		}
	}
	return true
}

func createBuiltinWithChromeRootStore(roots []byte) (*certVerifyProcBuiltin, error) {
	chromeRoot, err := compiledTrustStoreChrome()
	if err != nil {
		return nil, err
	}
	store, err := createSSLSystemTrustStoreChromeRoot(chromeRoot, roots)
	if err != nil {
		return nil, err
	}
	return &certVerifyProcBuiltin{systemTrustStore: store}, nil
}

// CertVerifyProc::Verify performs the offline server-auth checks for proxy TLS.
// The caller supplies the peer's leaf first, followed by the intermediates.
func (v *certVerifyProcBuiltin) verify(ctx context.Context, cert *X509Certificate, hostname string,
	ocspResponse, sctList []byte, flags uint32, now func() time.Time) (CertVerifyResult, error) {
	base.Check(cert != nil, "CertVerifyProc: missing certificate")
	var verifyResult CertVerifyResult
	verifyResult.reset()
	verifyResult.VerifiedCert = cert
	if err := ctx.Err(); err != nil {
		return verifyResult, err
	}
	rv := v.verifyInternal(ctx, cert, hostname, ocspResponse, sctList, flags, now, &verifyResult)
	if err := ctx.Err(); err != nil {
		return verifyResult, err
	}

	base.Check(verifyResult.VerifiedCert != nil, "CertVerifyProc: missing verified certificate")
	if rv == netbase.OK {
		base.Check(len(verifyResult.VerifiedCert.CertBuffers) == len(verifyResult.PublicKeyHashes),
			"CertVerifyProc: missing public key hash for verified chain")
	}
	if !inspectSignatureAlgorithmsInChain(verifyResult.VerifiedCert) {
		verifyResult.CertStatus |= CERT_STATUS_INVALID
		rv = MapCertStatusToNetError(verifyResult.CertStatus)
	}
	if !cert.VerifyNameMatch(hostname) {
		verifyResult.CertStatus |= CERT_STATUS_COMMON_NAME_INVALID
		rv = MapCertStatusToNetError(verifyResult.CertStatus)
	}
	if verifyResult.OCSPResult.ResponseStatus == pki.OCSPNotChecked {
		bestEffortCheckOCSP(ocspResponse, verifyResult.VerifiedCert, now, &verifyResult.OCSPResult)
	}
	for _, hash := range verifyResult.PublicKeyHashes {
		if !builtinCRLSet.isKnownInterceptionKey(hash) {
			continue
		}
		if verifyResult.CertStatus&CERT_STATUS_REVOKED != 0 {
			verifyResult.CertStatus |= CERT_STATUS_KNOWN_INTERCEPTION_BLOCKED
			rv = MapCertStatusToNetError(verifyResult.CertStatus)
		} else {
			verifyResult.CertStatus |= CERT_STATUS_KNOWN_INTERCEPTION_DETECTED
		}
		break
	}
	dnsNames, ipAddrs := cert.GetSubjectAltName()
	if hasNameConstraintsViolation(verifyResult.PublicKeyHashes, cert.Subject.CommonName, dnsNames, ipAddrs) {
		verifyResult.CertStatus |= CERT_STATUS_NAME_CONSTRAINT_VIOLATION
		rv = MapCertStatusToNetError(verifyResult.CertStatus)
	}
	weakKey := examinePublicKeys(verifyResult.VerifiedCert)
	if weakKey {
		verifyResult.CertStatus |= CERT_STATUS_WEAK_KEY
		if rv == netbase.OK || netbase.IsCertificateError(rv) {
			rv = MapCertStatusToNetError(verifyResult.CertStatus)
		}
	}
	if verifyResult.IsIssuedByKnownRoot && hasTooLongValidity(cert) {
		verifyResult.CertStatus |= CERT_STATUS_VALIDITY_TOO_LONG
		if rv == netbase.OK {
			rv = MapCertStatusToNetError(verifyResult.CertStatus)
		}
	}
	if verifyResult.IsIssuedByKnownRoot && netbase.IsHostnameNonUnique(hostname) {
		// build.sh sets is_cronet_build=true, so this flag does not replace rv.
		verifyResult.CertStatus |= CERT_STATUS_NON_UNIQUE_NAME
	}
	if rv != netbase.OK {
		return verifyResult, rv
	}
	return verifyResult, nil
}

func checkNameConstraints(dnsNames, domains []string) bool {
	for _, host := range dnsNames {
		ok := false
		dnsName, hostInfo := netbase.CanonicalizeHost(host)
		if hostInfo.IsIPAddress() {
			continue
		}
		if !netbase.HostHasRegistryControlledDomain(dnsName, false, true) {
			continue
		}
		for _, domain := range domains {
			if len(dnsName) <= len(domain) {
				continue
			}
			suffix := dnsName[len(dnsName)-len(domain):]
			if !base.EqualsCaseInsensitiveASCII(suffix, domain) {
				continue
			}
			ok = true
			break
		}
		if !ok {
			return false
		}
	}
	return true
}

func hasNameConstraintsViolation(publicKeyHashes [][32]byte, commonName string, dnsNames []string, ipAddrs []der.Input) bool {
	domainsANSSI := [...]string{".fr", ".gp", ".gf", ".mq", ".re", ".yt", ".pm", ".bl", ".mf", ".wf", ".pf", ".nc", ".tf"}
	domainsTest := [...]string{".example.com"}
	limits := [...]struct {
		publicKeyHash [32]byte
		domains       []string
	}{
		{
			publicKeyHash: [32]byte{
				0x86, 0xc1, 0x3a, 0x34, 0x08, 0xdd, 0x1a, 0xa7,
				0x7e, 0xe8, 0xb6, 0x94, 0x7c, 0x03, 0x95, 0x87,
				0x72, 0xf5, 0x31, 0x24, 0x8c, 0x16, 0x27, 0xbe,
				0xfb, 0x2c, 0x4f, 0x4b, 0x04, 0xd0, 0x44, 0x96,
			},
			domains: domainsANSSI[:],
		},
		{
			publicKeyHash: [32]byte{
				0xa2, 0x2a, 0x88, 0x82, 0xba, 0x0c, 0xae, 0x9d,
				0xf2, 0xc4, 0x5b, 0x15, 0xa6, 0x1e, 0xfd, 0xfd,
				0x19, 0x6b, 0xb1, 0x09, 0x19, 0xfd, 0xac, 0x77,
				0x9b, 0xd6, 0x08, 0x66, 0xda, 0xa8, 0xd2, 0x88,
			},
			domains: domainsTest[:],
		},
	}

	for _, limit := range limits {
		for _, hash := range publicKeyHashes {
			if hash != limit.publicKeyHash {
				continue
			}
			if len(dnsNames) == 0 && len(ipAddrs) == 0 {
				names := []string{commonName}
				if !checkNameConstraints(names, limit.domains) {
					return true
				}
			} else {
				if !checkNameConstraints(dnsNames, limit.domains) {
					return true
				}
			}
		}
	}
	return false
}

func hasTooLongValidity(cert *X509Certificate) bool {
	start, expiry := cert.ValidStart, cert.ValidExpiry
	const nullTime = -11644473600 // 1601-01-01, base::Time's null value.
	// A four-digit X.509 year cannot reach base::Time::Max().
	if start == nullTime || expiry == nullTime || start > expiry {
		return true
	}
	duration := expiry - start
	const (
		march152029 = 1868227200
		march152027 = 1805068800
		march152026 = 1773532800
	)
	if start >= march152029 {
		return duration > 47*86400
	}
	if start >= march152027 {
		return duration > 100*86400
	}
	if start >= march152026 {
		return duration > 200*86400
	}
	return duration > 398*86400
}
