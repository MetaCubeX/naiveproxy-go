// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/ocsp.{h,cc} and include/openssl/pki/ocsp.h
// at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"bytes"
	"crypto/sha1"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/base64"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type OCSPRevocationStatus int

const (
	OCSPGood OCSPRevocationStatus = iota
	OCSPRevoked
	OCSPUnknown
)

type OCSPResponseStatus int

const (
	OCSPNotChecked OCSPResponseStatus = iota
	OCSPMissing
	OCSPProvided
	OCSPErrorResponse
	OCSPBadProducedAt
	OCSPNoMatchingResponse
	OCSPInvalidDate
	OCSPParseResponseError
	OCSPParseResponseDataError
	OCSPUnhandledCriticalExtension
)

type OCSPVerifyResult struct {
	ResponseStatus   OCSPResponseStatus
	RevocationStatus OCSPRevocationStatus
}

func (r OCSPVerifyResult) Equal(other OCSPVerifyResult) bool {
	if r.ResponseStatus != other.ResponseStatus {
		return false
	}
	if r.ResponseStatus == OCSPProvided {
		return r.RevocationStatus == other.RevocationStatus
	}
	return true
}

type OCSPCertID struct {
	HashAlgorithm                               DigestAlgorithm
	IssuerNameHash, IssuerKeyHash, SerialNumber der.Input
}

type OCSPCertStatus struct {
	Status           OCSPRevocationStatus
	RevocationTime   der.GeneralizedTime
	HasReason        bool
	RevocationReason uint8
}

type OCSPSingleResponse struct {
	CertIDTLV     der.Input
	CertStatus    OCSPCertStatus
	ThisUpdate    der.GeneralizedTime
	HasNextUpdate bool
	NextUpdate    der.GeneralizedTime
	HasExtensions bool
	Extensions    der.Input
}

type ResponderType int

const (
	ResponderName ResponderType = iota
	ResponderKeyHash
)

type ResponderID struct {
	Type          ResponderType
	Name, KeyHash der.Input
}

type OCSPResponseData struct {
	Version       uint8
	ResponderID   ResponderID
	ProducedAt    der.GeneralizedTime
	Responses     []der.Input
	HasExtensions bool
	Extensions    der.Input
}

type OCSPResponse struct {
	Status             uint8
	Data               der.Input
	SignatureAlgorithm SignatureAlgorithm
	Signature          der.BitString
	HasCerts           bool
	Certs              []der.Input
}

const kBasicOCSPResponseOid = "\x2b\x06\x01\x05\x05\x07\x30\x01\x01"
const ocspExplicit = bs.ContextSpecific | bs.Constructed

// OCSPCertStatus::RevocationReason and OCSPResponse::ResponseStatus
// are encoded as ASN.1 ENUMERATED, with one unused value in each range.
const (
	ocspReasonUnused     = 7
	ocspReasonLast       = 10 // aACompromise
	ocspStatusSuccessful = 0
	ocspStatusUnused     = 4
	ocspStatusLast       = 6 // unauthorized
)

func ParseOCSPCertID(rawTLV der.Input, out *OCSPCertID) bool {
	outerParser := der.NewParser(rawTLV)
	var parser der.Parser
	if !outerParser.ReadSequence(&parser) {
		return false
	}
	if outerParser.HasMore() {
		return false
	}

	var sigalgTLV der.Input
	if !parser.ReadRawTLV(&sigalgTLV) {
		return false
	}
	if !ParseHashAlgorithm(sigalgTLV, &out.HashAlgorithm) {
		return false
	}
	if !parser.ReadTag(bs.OctetString, &out.IssuerNameHash) {
		return false
	}
	if !parser.ReadTag(bs.OctetString, &out.IssuerKeyHash) {
		return false
	}
	if !parser.ReadTag(bs.Integer, &out.SerialNumber) {
		return false
	}
	return !parser.HasMore()
}

func parseRevokedInfo(rawTLV der.Input, out *OCSPCertStatus) bool {
	parser := der.NewParser(rawTLV)
	if !parser.ReadGeneralizedTime(&out.RevocationTime) {
		return false
	}

	var reasonInput der.Input
	if !parser.ReadOptionalTag(ocspExplicit|0, &reasonInput, &out.HasReason) {
		return false
	}
	if out.HasReason {
		reasonParser := der.NewParser(reasonInput)
		var reasonValueInput der.Input
		var reasonValue uint8
		if !reasonParser.ReadTag(bs.Enumerated, &reasonValueInput) {
			return false
		}
		if !der.ParseUint8(reasonValueInput, &reasonValue) {
			return false
		}
		if reasonValue > ocspReasonLast {
			return false
		}
		out.RevocationReason = reasonValue
		if out.RevocationReason == ocspReasonUnused {
			return false
		}
		if reasonParser.HasMore() {
			return false
		}
	}
	return !parser.HasMore()
}

func parseCertStatus(rawTLV der.Input, out *OCSPCertStatus) bool {
	parser := der.NewParser(rawTLV)
	var statusTag bs.Tag
	var status der.Input
	if !parser.ReadTagAndValue(&statusTag, &status) {
		return false
	}
	out.HasReason = false
	if statusTag == bs.ContextSpecific|0 {
		out.Status = OCSPGood
	} else if statusTag == ocspExplicit|1 {
		out.Status = OCSPRevoked
		if !parseRevokedInfo(status, out) {
			return false
		}
	} else if statusTag == bs.ContextSpecific|2 {
		out.Status = OCSPUnknown
	} else {
		return false
	}
	return !parser.HasMore()
}

func appendHashAsOctetString(md *digest.MD, cbb *bs.CBB, value der.Input) bool {
	var octetString bs.CBB
	var hashLen int
	var hashBuffer [digest.MaxMDSize]byte
	return cbb.AddASN1(&octetString, bs.OctetString) &&
		digest.Digest(value, hashBuffer[:], &hashLen, md) &&
		octetString.AddBytes(hashBuffer[:hashLen]) && cbb.Flush()
}

func ParseOCSPSingleResponse(rawTLV der.Input, out *OCSPSingleResponse) bool {
	outerParser := der.NewParser(rawTLV)
	var parser der.Parser
	if !outerParser.ReadSequence(&parser) {
		return false
	}
	if outerParser.HasMore() {
		return false
	}

	if !parser.ReadRawTLV(&out.CertIDTLV) {
		return false
	}
	var statusTLV der.Input
	if !parser.ReadRawTLV(&statusTLV) {
		return false
	}
	if !parseCertStatus(statusTLV, &out.CertStatus) {
		return false
	}
	if !parser.ReadGeneralizedTime(&out.ThisUpdate) {
		return false
	}
	var nextUpdateInput der.Input
	if !parser.ReadOptionalTag(ocspExplicit|0, &nextUpdateInput, &out.HasNextUpdate) {
		return false
	}
	if out.HasNextUpdate {
		nextUpdateParser := der.NewParser(nextUpdateInput)
		if !nextUpdateParser.ReadGeneralizedTime(&out.NextUpdate) {
			return false
		}
		if nextUpdateParser.HasMore() {
			return false
		}
	}
	if !parser.ReadOptionalTag(ocspExplicit|1, &out.Extensions, &out.HasExtensions) {
		return false
	}
	return !parser.HasMore()
}

func parseResponderID(rawTLV der.Input, out *ResponderID) bool {
	parser := der.NewParser(rawTLV)
	var idTag bs.Tag
	var idInput der.Input
	if !parser.ReadTagAndValue(&idTag, &idInput) {
		return false
	}
	if idTag == ocspExplicit|1 {
		out.Type = ResponderName
		out.Name = idInput
	} else if idTag == ocspExplicit|2 {
		keyParser := der.NewParser(idInput)
		var keyHash der.Input
		if !keyParser.ReadTag(bs.OctetString, &keyHash) {
			return false
		}
		if keyParser.HasMore() {
			return false
		}
		if keyHash.Size() != sha1.Size {
			return false
		}
		out.Type = ResponderKeyHash
		out.KeyHash = keyHash
	} else {
		return false
	}
	return !parser.HasMore()
}

func ParseOCSPResponseData(rawTLV der.Input, out *OCSPResponseData) bool {
	outerParser := der.NewParser(rawTLV)
	var parser der.Parser
	if !outerParser.ReadSequence(&parser) {
		return false
	}
	if outerParser.HasMore() {
		return false
	}

	var versionInput der.Input
	var versionPresent bool
	if !parser.ReadOptionalTag(ocspExplicit|0, &versionInput, &versionPresent) {
		return false
	}
	if versionPresent {
		versionParser := der.NewParser(versionInput)
		if !versionParser.ReadUint8(&out.Version) {
			return false
		}
		if versionParser.HasMore() {
			return false
		}
	} else {
		out.Version = 0
	}
	if out.Version != 0 {
		return false
	}

	var responderInput der.Input
	if !parser.ReadRawTLV(&responderInput) {
		return false
	}
	if !parseResponderID(responderInput, &out.ResponderID) {
		return false
	}
	if !parser.ReadGeneralizedTime(&out.ProducedAt) {
		return false
	}

	var responsesParser der.Parser
	if !parser.ReadSequence(&responsesParser) {
		return false
	}
	out.Responses = nil
	for responsesParser.HasMore() {
		var singleResponse der.Input
		if !responsesParser.ReadRawTLV(&singleResponse) {
			return false
		}
		out.Responses = append(out.Responses, singleResponse)
	}
	if !parser.ReadOptionalTag(ocspExplicit|1, &out.Extensions, &out.HasExtensions) {
		return false
	}
	return !parser.HasMore()
}

func parseBasicOCSPResponse(rawTLV der.Input, out *OCSPResponse) bool {
	outerParser := der.NewParser(rawTLV)
	var parser der.Parser
	if !outerParser.ReadSequence(&parser) {
		return false
	}
	if outerParser.HasMore() {
		return false
	}

	if !parser.ReadRawTLV(&out.Data) {
		return false
	}
	var sigalgTLV der.Input
	if !parser.ReadRawTLV(&sigalgTLV) {
		return false
	}
	sigalg, ok := ParseSignatureAlgorithm(sigalgTLV)
	if !ok {
		return false
	}
	out.SignatureAlgorithm = sigalg
	signature, ok := parser.ReadBitString()
	if !ok {
		return false
	}
	out.Signature = signature

	var certsInput der.Input
	if !parser.ReadOptionalTag(ocspExplicit|0, &certsInput, &out.HasCerts) {
		return false
	}
	out.Certs = nil
	if out.HasCerts {
		certsSeqParser := der.NewParser(certsInput)
		var certsParser der.Parser
		if !certsSeqParser.ReadSequence(&certsParser) {
			return false
		}
		if certsSeqParser.HasMore() {
			return false
		}
		for certsParser.HasMore() {
			var certTLV der.Input
			if !certsParser.ReadRawTLV(&certTLV) {
				return false
			}
			out.Certs = append(out.Certs, certTLV)
		}
	}
	return !parser.HasMore()
}

func ParseOCSPResponse(rawTLV der.Input, out *OCSPResponse) bool {
	outerParser := der.NewParser(rawTLV)
	var parser der.Parser
	if !outerParser.ReadSequence(&parser) {
		return false
	}
	if outerParser.HasMore() {
		return false
	}

	var responseStatusInput der.Input
	var responseStatus uint8
	if !parser.ReadTag(bs.Enumerated, &responseStatusInput) {
		return false
	}
	if !der.ParseUint8(responseStatusInput, &responseStatus) {
		return false
	}
	if responseStatus > ocspStatusLast {
		return false
	}
	out.Status = responseStatus
	if out.Status == ocspStatusUnused {
		return false
	}
	if out.Status == ocspStatusSuccessful {
		var outerBytesParser, bytesParser der.Parser
		if !parser.ReadConstructed(ocspExplicit|0, &outerBytesParser) {
			return false
		}
		if !outerBytesParser.ReadSequence(&bytesParser) {
			return false
		}
		if outerBytesParser.HasMore() {
			return false
		}
		var typeOID der.Input
		if !bytesParser.ReadTag(bs.Object, &typeOID) {
			return false
		}
		if !typeOID.Equal(der.Input(kBasicOCSPResponseOid)) {
			return false
		}
		var response der.Input
		if !bytesParser.ReadTag(bs.OctetString, &response) {
			return false
		}
		if !parseBasicOCSPResponse(response, out) {
			return false
		}
		if bytesParser.HasMore() {
			return false
		}
	}
	return !parser.HasMore()
}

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
