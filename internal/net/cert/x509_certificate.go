// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/x509_certificate.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
)

// X509Certificate retains the read-only DER buffers received from the TLS
// stack. Like X509Certificate::CreateFromBuffer, construction checks the
// leaf's fields only. Path building and signature verification are separate.
type X509Certificate struct {
	CertBuffers [][]byte
	parsedFields
}

type parsedFields struct {
	Subject, Issuer         CertPrincipal
	ValidStart, ValidExpiry int64 // seconds since the Unix epoch
	SerialNumber            der.Input
	SignatureAlgorithm      *pki.SignatureAlgorithm
}

type certificateFormat uint8

const (
	formatSingleCertificate certificateFormat = 1 << iota
	formatPEMCertSequence
	formatPKCS7
	formatAuto = formatSingleCertificate | formatPEMCertSequence | formatPKCS7
)

var formatDecodePriority = [...]certificateFormat{formatSingleCertificate, formatPKCS7}

const (
	certificateHeader = "CERTIFICATE"
	pkcs7Header       = "PKCS7"
)

func splitOnChar(name string, separator byte) (string, string) {
	pos := strings.IndexByte(name, separator)
	if pos < 0 {
		return name, ""
	}
	return name[:pos], name[pos:]
}

func createCertBufferFromBytesWithSanityCheck(data []byte) []byte {
	var tbs, algorithm der.Input
	var signature der.BitString
	if !pki.ParseCertificate(data, &tbs, &algorithm, &signature, nil) {
		return nil
	}
	return bytes.Clone(data)
}

func certBuffersFromCertAndIntermediates(certBuffer []byte, intermediates [][]byte) [][]byte {
	result := make([][]byte, 1, 1+len(intermediates))
	result[0] = certBuffer
	result = append(result, intermediates...)
	return result
}

// CreateFromBufferUnsafeOptions with the default parsing options.
func createFromBuffer(certBuffer []byte, intermediates [][]byte) *X509Certificate {
	var parsed parsedFields
	if !parsed.initialize(certBuffer) {
		return nil
	}
	return newX509Certificate(parsed, certBuffer, intermediates)
}

// CreateFromDERCertChain uses CreateFromDERCertChainUnsafeOptions with the
// default parsing options and takes ownership of copies of the DER views.
func CreateFromDERCertChain(chain [][]byte) *X509Certificate {
	if len(chain) == 0 {
		return nil
	}
	intermediateCACerts := make([][]byte, 0, len(chain)-1)
	for i := 1; i < len(chain); i++ {
		intermediateCACerts = append(intermediateCACerts, bytes.Clone(chain[i]))
	}
	return createFromBuffer(bytes.Clone(chain[0]), intermediateCACerts)
}

func createCertificateListFromBytes(data []byte, format certificateFormat) []*X509Certificate {
	var certificates [][]byte
	pemHeaders := []string{certificateHeader}
	if format&formatPKCS7 != 0 {
		pemHeaders = append(pemHeaders, pkcs7Header)
	}

	pemTokenizer := pki.NewPEMTokenizer(string(data), pemHeaders)
	for pemTokenizer.GetNext() {
		decoded := []byte(pemTokenizer.Data())
		var handle []byte
		if format&formatPEMCertSequence != 0 {
			handle = createCertBufferFromBytesWithSanityCheck(decoded)
		}
		if handle != nil {
			// After a successful PEM block, only accept a certificate sequence.
			format = formatPEMCertSequence
			certificates = append(certificates, handle)
			continue
		}
		if format&^formatPEMCertSequence != 0 {
			for i := 0; len(certificates) == 0 && i < len(formatDecodePriority); i++ {
				if format&formatDecodePriority[i] != 0 {
					certificates = createCertBuffersFromBytes(decoded, formatDecodePriority[i])
				}
			}
		}
		break
	}

	for i := 0; len(certificates) == 0 && i < len(formatDecodePriority); i++ {
		if format&formatDecodePriority[i] != 0 {
			certificates = createCertBuffersFromBytes(data, formatDecodePriority[i])
		}
	}

	var results []*X509Certificate
	for _, raw := range certificates {
		if cert := createFromBuffer(raw, nil); cert != nil {
			results = append(results, cert)
		}
	}
	return results
}

func (c *X509Certificate) cloneWithDifferentIntermediates(intermediates [][]byte) *X509Certificate {
	if sameCertBuffers(intermediates, c.CertBuffers[1:]) {
		return c
	}
	return newX509Certificate(c.parsedFields.clone(), c.CertBuffers[0], intermediates)
}

// Vector equality compares CRYPTO_BUFFER identities. Two different buffers
// with identical DER still require a new vector. Parsed DER is nonempty.
func sameCertBuffers(a, b [][]byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i, buf := range a {
		if len(buf) == 0 || len(buf) != len(b[i]) || &buf[0] != &b[i][0] {
			return false
		}
	}
	return true
}

func (c *X509Certificate) GetSubjectAltName() ([]string, []der.Input) {
	var tbsTLV, algTLV der.Input
	var signature der.BitString
	if !pki.ParseCertificate(c.CertBuffers[0], &tbsTLV, &algTLV, &signature, nil) {
		return nil, nil
	}
	var tbs pki.ParsedTbsCertificate
	if !pki.ParseTbsCertificate(tbsTLV, defaultParseCertificateOptions(), &tbs, nil) {
		return nil, nil
	}
	if tbs.ExtensionsTLV == nil {
		return nil, nil
	}
	var extensions pki.Extensions
	if !pki.ParseExtensions(*tbs.ExtensionsTLV, &extensions) {
		return nil, nil
	}
	var san pki.ParsedExtension
	if !pki.ConsumeExtension(der.Input(pki.SubjectAltNameOID), extensions, &san) {
		return nil, nil
	}
	var errs pki.CertErrors
	names := pki.CreateGeneralNames(san.Value, &errs)
	if names == nil {
		return nil, nil
	}
	return names.DNSNames, names.IPAddresses
}

func VerifyHostname(hostname string, certSANDNSNames []string, certSANIPAddrs []der.Input) bool {
	if len(certSANDNSNames) == 0 && len(certSANIPAddrs) == 0 {
		return false
	}
	referenceName, hostInfo := netbase.CanonicalizeHostSupportsBareIPV6(hostname)
	if referenceName == "" {
		return false
	}
	if hostInfo.IsIPAddress() {
		ip := hostInfo.AddressSpan()
		for _, addr := range certSANIPAddrs {
			if addr.Equal(ip) {
				return true
			}
		}
		return false
	}
	if referenceName == "." || !netbase.IsCanonicalizedHostCompliant(referenceName) {
		return false
	}
	referenceName = strings.TrimSuffix(referenceName, ".")
	referenceHost, referenceDomain := splitOnChar(referenceName, '.')
	allowWildcards := false
	if referenceDomain != "" {
		// The canonical reference name is nonempty, so the result is present.
		registry, _ := netbase.GetCanonicalHostRegistry(referenceName, true, false)
		registryLength := len(registry)
		isRegistryControlled := registryLength != 0 && registryLength == len(referenceDomain)-1
		allowWildcards = !isRegistryControlled && strings.Trim(referenceName, "0123456789.") != ""
	}
	for _, certSANDNSName := range certSANDNSNames {
		if certSANDNSName == "" || strings.IndexByte(certSANDNSName, 0) >= 0 {
			continue
		}
		presentedName := strings.TrimSuffix(base.ToLowerASCII(certSANDNSName), ".")
		if len(presentedName) > len(referenceName) {
			continue
		}
		presentedHost, presentedDomain := splitOnChar(presentedName, '.')
		if presentedDomain != referenceDomain {
			continue
		}
		if presentedHost != "*" {
			if presentedHost == referenceHost {
				return true
			}
			continue
		}
		if !allowWildcards {
			continue
		}
		return true
	}
	return false
}

func (c *X509Certificate) VerifyNameMatch(hostname string) bool {
	certSANDNSNames, certSANIPAddrs := c.GetSubjectAltName()
	return VerifyHostname(hostname, certSANDNSNames, certSANIPAddrs)
}

type publicKeyType uint8

const (
	publicKeyTypeUnknown publicKeyType = iota
	publicKeyTypeRSA
	publicKeyTypeECDSA
)

func getPublicKeyInfo(cert der.Input) (int, publicKeyType) {
	var spki der.Input
	if !extractSPKIFromDERCert(cert, &spki) {
		return 0, publicKeyTypeUnknown
	}
	key := publicKeyFromBytes(spki)
	if key == nil {
		return 0, publicKeyTypeUnknown
	}
	keyType := publicKeyTypeUnknown
	switch key.ID() {
	case evp.KeyRSA:
		keyType = publicKeyTypeRSA
	case evp.KeyEC:
		keyType = publicKeyTypeECDSA
	}
	return key.Bits(), keyType
}

func createCertBuffersFromBytes(data []byte, format certificateFormat) [][]byte {
	var results [][]byte
	switch format {
	case formatSingleCertificate:
		handle := createCertBufferFromBytesWithSanityCheck(data)
		if handle != nil {
			results = append(results, handle)
		}
	case formatPKCS7:
		createCertBuffersFromPKCS7Bytes(data, &results)
	default:
		panic("unexpected certificate format")
	}
	return results
}

func isSelfSigned(buf der.Input) bool {
	parsed := parseCertificateFromBuffer(buf, nil)
	if parsed == nil {
		return false
	}
	return pki.VerifyCertificateIsSelfSigned(parsed, nil, nil)
}

// Both X509Certificate constructors keep a reference to the leaf. The
// copy constructor also copies ParsedFields before replacing the chain.
func newX509Certificate(parsed parsedFields, certBuffer []byte, intermediates [][]byte) *X509Certificate {
	return &X509Certificate{
		CertBuffers:  certBuffersFromCertAndIntermediates(certBuffer, intermediates),
		parsedFields: parsed,
	}
}

// ParsedFields' copy constructor retains the serial-number view into the
// immutable leaf DER. The principals' vectors and optional algorithm are values.
func (p parsedFields) clone() parsedFields {
	for _, principal := range []*CertPrincipal{&p.Subject, &p.Issuer} {
		principal.OrganizationNames = append([]string(nil), principal.OrganizationNames...)
		principal.OrganizationUnitNames = append([]string(nil), principal.OrganizationUnitNames...)
	}
	if p.SignatureAlgorithm != nil {
		algorithm := *p.SignatureAlgorithm
		p.SignatureAlgorithm = &algorithm
	}
	return p
}

func (p *parsedFields) initialize(buf der.Input) bool {
	var tbsTLV, algTLV der.Input
	var signature der.BitString
	if !pki.ParseCertificate(buf, &tbsTLV, &algTLV, &signature, nil) {
		return false
	}
	var tbs pki.ParsedTbsCertificate
	if !pki.ParseTbsCertificate(tbsTLV, defaultParseCertificateOptions(), &tbs, nil) {
		return false
	}
	if !p.Subject.ParseDistinguishedName(tbs.SubjectTLV, pki.DefaultPrintableString) {
		return false
	}
	if !p.Issuer.ParseDistinguishedName(tbs.IssuerTLV, pki.DefaultPrintableString) {
		return false
	}
	if !der.GeneralizedTimeToPosixTime(tbs.ValidityNotBefore, &p.ValidStart) {
		return false
	}
	if !der.GeneralizedTimeToPosixTime(tbs.ValidityNotAfter, &p.ValidExpiry) {
		return false
	}
	p.SerialNumber = tbs.SerialNumber
	if alg, ok := pki.ParseSignatureAlgorithm(tbs.SignatureAlgorithmTLV); ok {
		p.SignatureAlgorithm = &alg
	}
	return true
}
