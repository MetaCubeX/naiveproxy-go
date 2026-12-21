// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/ocsp.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"bytes"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/base64"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func verifyHash(md *digest.MD, hash, value der.Input) bool {
	var valueHashLen int
	var valueHash [digest.MaxMDSize]byte
	if !digest.Digest(value, valueHash[:], &valueHashLen, md) {
		return false
	}
	return hash.Equal(valueHash[:valueHashLen])
}

func getSubjectPublicKeyBytes(spkiTLV der.Input, spkTLV *der.Input) bool {
	var outer, inner, alg, spk bs.CBS
	var unusedBitCount uint8
	outer.Init(spkiTLV)
	if !outer.GetASN1(&inner, bs.Sequence) ||
		!inner.GetASN1(&alg, bs.Sequence) ||
		!inner.GetASN1(&spk, bs.BitString) ||
		!spk.GetU8(&unusedBitCount) || unusedBitCount != 0 {
		return false
	}
	*spkTLV = spk.Data()
	return true
}

func checkCertIDMatchesCertificate(id *OCSPCertID, certificate, issuerCertificate *ParsedCertificate) bool {
	var md *digest.MD
	switch id.HashAlgorithm {
	case Md2, Md4, Md5:
		return false
	case Sha1:
		md = digest.SHA1()
	case Sha256:
		md = digest.SHA256()
	case Sha384:
		md = digest.SHA384()
	case Sha512:
		md = digest.SHA512()
	default:
		return false
	}
	if !verifyHash(md, id.IssuerNameHash, certificate.TBS.IssuerTLV) {
		return false
	}
	var keyTLV der.Input
	if !getSubjectPublicKeyBytes(issuerCertificate.TBS.SPKITLV, &keyTLV) {
		return false
	}
	if !verifyHash(md, id.IssuerKeyHash, keyTLV) {
		return false
	}
	return id.SerialNumber.Equal(certificate.TBS.SerialNumber)
}

func ocspParseCertificate(raw der.Input) *ParsedCertificate {
	parseOptions := ParseCertificateOptions{AllowInvalidSerialNumbers: true}
	var errors CertErrors
	return CreateParsedCertificateFromBuffer(bytes.Clone(raw), parseOptions, &errors)
}

func checkResponderIDMatchesCertificate(id *ResponderID, cert *ParsedCertificate) bool {
	switch id.Type {
	case ResponderName:
		var nameRDN, certRDN der.Input
		nameParser := der.NewParser(id.Name)
		certParser := der.NewParser(cert.TBS.SubjectTLV)
		if !nameParser.ReadTag(bs.Sequence, &nameRDN) ||
			!certParser.ReadTag(bs.Sequence, &certRDN) {
			return false
		}
		return VerifyNameMatch(nameRDN, certRDN)
	case ResponderKeyHash:
		var key der.Input
		if !getSubjectPublicKeyBytes(cert.TBS.SPKITLV, &key) {
			return false
		}
		return verifyHash(digest.SHA1(), id.KeyHash, key)
	}
	return false
}

func verifyAuthorizedResponderCert(responderCertificate, issuerCertificate *ParsedCertificate) bool {
	if responderCertificate.SignatureAlgorithm == nil ||
		!VerifySignedDataWithSPKI(*responderCertificate.SignatureAlgorithm,
			responderCertificate.TbsCertificateTLV,
			responderCertificate.SignatureValue,
			issuerCertificate.TBS.SPKITLV, nil) {
		return false
	}
	if !responderCertificate.HasExtendedKeyUsage {
		return false
	}
	for _, keyPurposeOID := range responderCertificate.ExtendedKeyUsage {
		if keyPurposeOID.Equal(der.Input(kOCSPSigning)) {
			return true
		}
	}
	return false
}

func verifyOCSPResponseSignatureGivenCert(response *OCSPResponse, cert *ParsedCertificate) bool {
	return VerifySignedDataWithSPKI(response.SignatureAlgorithm, response.Data,
		response.Signature, cert.TBS.SPKITLV, nil)
}

func verifyOCSPResponseSignature(response *OCSPResponse, responseData *OCSPResponseData,
	issuerCertificate *ParsedCertificate) bool {
	if checkResponderIDMatchesCertificate(&responseData.ResponderID, issuerCertificate) &&
		verifyOCSPResponseSignatureGivenCert(response, issuerCertificate) {
		return true
	}

	for _, responderCertTLV := range response.Certs {
		curResponderCertificate := ocspParseCertificate(responderCertTLV)
		if curResponderCertificate == nil {
			continue
		}
		if !checkResponderIDMatchesCertificate(&responseData.ResponderID, curResponderCertificate) {
			continue
		}
		if !verifyAuthorizedResponderCert(curResponderCertificate, issuerCertificate) {
			continue
		}
		if verifyOCSPResponseSignatureGivenCert(response, curResponderCertificate) {
			return true
		}
	}
	return false
}

func parseOCSPResponseDataExtensions(responseExtensions der.Input, responseDetails *OCSPResponseStatus) bool {
	var extensions Extensions
	if !ParseExtensions(responseExtensions, &extensions) {
		*responseDetails = OCSPParseResponseDataError
		return false
	}
	for _, ext := range extensions {
		if ext.Critical {
			*responseDetails = OCSPUnhandledCriticalExtension
			return false
		}
	}
	return true
}

func parseOCSPSingleResponseExtensions(singleExtensions der.Input, responseDetails *OCSPResponseStatus) bool {
	var extensions Extensions
	if !ParseExtensions(singleExtensions, &extensions) {
		*responseDetails = OCSPParseResponseDataError
		return false
	}
	const ctOCSPExtOID = "\x2b\x06\x01\x04\x01\xd6\x79\x02\x04\x05"
	ctExtOID := der.Input(ctOCSPExtOID)
	for _, ext := range extensions {
		if ext.OID.Equal(ctExtOID) {
			continue
		}
		if ext.Critical {
			*responseDetails = OCSPUnhandledCriticalExtension
			return false
		}
	}
	return true
}

func getRevocationStatusForCert(responseData *OCSPResponseData, cert, issuerCertificate *ParsedCertificate,
	verifyTimeEpochSeconds int64, maxAgeSeconds *int64, responseDetails *OCSPResponseStatus) OCSPRevocationStatus {
	result := OCSPUnknown
	*responseDetails = OCSPNoMatchingResponse

	for _, singleResponseDER := range responseData.Responses {
		var singleResponse OCSPSingleResponse
		if !ParseOCSPSingleResponse(singleResponseDER, &singleResponse) {
			return OCSPUnknown
		}
		if singleResponse.HasExtensions &&
			!parseOCSPSingleResponseExtensions(singleResponse.Extensions, responseDetails) {
			return OCSPUnknown
		}

		var certID OCSPCertID
		if !ParseOCSPCertID(singleResponse.CertIDTLV, &certID) {
			return OCSPUnknown
		}
		if !checkCertIDMatchesCertificate(&certID, cert, issuerCertificate) {
			continue
		}

		var nextUpdate *der.GeneralizedTime
		if singleResponse.HasNextUpdate {
			nextUpdate = &singleResponse.NextUpdate
		}
		if !CheckRevocationDateValid(singleResponse.ThisUpdate, nextUpdate,
			verifyTimeEpochSeconds, maxAgeSeconds) {
			if *responseDetails != OCSPProvided {
				*responseDetails = OCSPInvalidDate
			}
			continue
		}

		// Among matching responses, revoked takes precedence over unknown,
		// which in turn takes precedence over good.
		if *responseDetails != OCSPProvided ||
			result == OCSPGood ||
			singleResponse.CertStatus.Status == OCSPRevoked {
			result = singleResponse.CertStatus.Status
		}
		*responseDetails = OCSPProvided
	}
	return result
}

func checkOCSP(rawResponse, certificateDER der.Input, certificate *ParsedCertificate,
	issuerCertificateDER der.Input, issuerCertificate *ParsedCertificate, verifyTimeEpochSeconds int64,
	maxAgeSeconds *int64, responseDetails *OCSPResponseStatus) OCSPRevocationStatus {
	*responseDetails = OCSPNotChecked
	if rawResponse.Empty() {
		*responseDetails = OCSPMissing
		return OCSPUnknown
	}

	var response OCSPResponse
	if !ParseOCSPResponse(rawResponse, &response) {
		*responseDetails = OCSPParseResponseError
		return OCSPUnknown
	}
	if response.Status != ocspStatusSuccessful {
		*responseDetails = OCSPErrorResponse
		return OCSPUnknown
	}
	var responseData OCSPResponseData
	if !ParseOCSPResponseData(response.Data, &responseData) {
		*responseDetails = OCSPParseResponseDataError
		return OCSPUnknown
	}
	if responseData.HasExtensions &&
		!parseOCSPResponseDataExtensions(responseData.Extensions, responseDetails) {
		return OCSPUnknown
	}

	if certificate == nil {
		certificate = ocspParseCertificate(certificateDER)
	}
	if issuerCertificate == nil {
		issuerCertificate = ocspParseCertificate(issuerCertificateDER)
	}
	if certificate == nil || issuerCertificate == nil {
		*responseDetails = OCSPNotChecked
		return OCSPUnknown
	}
	if responseData.ProducedAt.Less(certificate.TBS.ValidityNotBefore) ||
		responseData.ProducedAt.Greater(certificate.TBS.ValidityNotAfter) {
		*responseDetails = OCSPBadProducedAt
		return OCSPUnknown
	}

	status := getRevocationStatusForCert(&responseData, certificate, issuerCertificate,
		verifyTimeEpochSeconds, maxAgeSeconds, responseDetails)
	if !verifyOCSPResponseSignature(&response, &responseData, issuerCertificate) {
		return OCSPUnknown
	}
	return status
}

func CheckOCSPWithDER(rawResponse, certificateDER, issuerCertificateDER der.Input,
	verifyTimeEpochSeconds int64, maxAgeSeconds *int64, responseDetails *OCSPResponseStatus) OCSPRevocationStatus {
	return checkOCSP(rawResponse, certificateDER, nil, issuerCertificateDER, nil,
		verifyTimeEpochSeconds, maxAgeSeconds, responseDetails)
}

func CheckOCSP(rawResponse der.Input, certificate, issuerCertificate *ParsedCertificate,
	verifyTimeEpochSeconds int64, maxAgeSeconds *int64, responseDetails *OCSPResponseStatus) OCSPRevocationStatus {
	return checkOCSP(rawResponse, nil, certificate, nil, issuerCertificate,
		verifyTimeEpochSeconds, maxAgeSeconds, responseDetails)
}

func appendHashAsOctetString(md *digest.MD, cbb *bs.CBB, value der.Input) bool {
	var octetString bs.CBB
	var hashLen int
	var hashBuffer [digest.MaxMDSize]byte
	return cbb.AddASN1(&octetString, bs.OctetString) &&
		digest.Digest(value, hashBuffer[:], &hashLen, md) &&
		octetString.AddBytes(hashBuffer[:hashLen]) && cbb.Flush()
}

func CreateOCSPRequest(cert, issuer *ParsedCertificate, requestDER *[]byte) bool {
	*requestDER = nil
	var cbb bs.CBB
	defer cbb.Cleanup()
	const initialBufferSize = 100
	if !cbb.Init(initialBufferSize) {
		return false
	}

	var ocspRequest bs.CBB
	if !cbb.AddASN1(&ocspRequest, bs.Sequence) {
		return false
	}
	var tbsRequest bs.CBB
	if !ocspRequest.AddASN1(&tbsRequest, bs.Sequence) {
		return false
	}
	var requestList bs.CBB
	if !tbsRequest.AddASN1(&requestList, bs.Sequence) {
		return false
	}
	var request bs.CBB
	if !requestList.AddASN1(&request, bs.Sequence) {
		return false
	}
	var reqCert bs.CBB
	if !request.AddASN1(&reqCert, bs.Sequence) {
		return false
	}

	md := digest.SHA1()
	if !digest.MarshalDigestAlgorithm(&reqCert, md) {
		return false
	}
	appendHashAsOctetString(md, &reqCert, issuer.TBS.SubjectTLV)
	var keyTLV der.Input
	if !getSubjectPublicKeyBytes(issuer.TBS.SPKITLV, &keyTLV) {
		return false
	}
	appendHashAsOctetString(md, &reqCert, keyTLV)
	var serialNumber bs.CBB
	if !reqCert.AddASN1(&serialNumber, bs.Integer) {
		return false
	}
	if !serialNumber.AddBytes(cert.TBS.SerialNumber) {
		return false
	}
	var resultBytes []byte
	if !cbb.Finish(&resultBytes) {
		return false
	}
	*requestDER = resultBytes
	return true
}

func CreateOCSPGetURL(cert, issuer *ParsedCertificate, ocspResponderURL string) (string, bool) {
	var ocspRequestDER []byte
	if !CreateOCSPRequest(cert, issuer, &ocspRequestDER) {
		return "", false
	}
	var n int
	if !base64.EncodedLength(&n, len(ocspRequestDER)) {
		return "", false
	}
	encoded := make([]byte, n)
	n = base64.EncodeBlock(encoded, ocspRequestDER)
	b64Encoded := string(encoded[:n])
	b64Encoded = FindAndReplace(b64Encoded, "+", "%2B")
	b64Encoded = FindAndReplace(b64Encoded, "/", "%2F")
	b64Encoded = FindAndReplace(b64Encoded, "=", "%3D")
	return ocspResponderURL + "/" + b64Encoded, true
}
