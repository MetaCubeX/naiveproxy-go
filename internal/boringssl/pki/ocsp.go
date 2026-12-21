// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/ocsp.{h,cc} and include/openssl/pki/ocsp.h
// at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"crypto/sha1"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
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
