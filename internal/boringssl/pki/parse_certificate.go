// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/parse_certificate.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type ParseCertificateOptions struct{ AllowInvalidSerialNumbers bool }
type CertificateVersion int

const (
	V1 CertificateVersion = iota
	V2
	V3
)

type ParsedTbsCertificate struct {
	Version                                        CertificateVersion
	SerialNumber, SignatureAlgorithmTLV, IssuerTLV der.Input
	ValidityNotBefore, ValidityNotAfter            der.GeneralizedTime
	ValidityTLV, SubjectTLV, SPKITLV               der.Input
	BytesAfterSPKI                                 []byte
	IssuerUniqueID, SubjectUniqueID                *der.BitString
	ExtensionsTLV                                  *der.Input
}

type ParsedExtension struct {
	OID, Value der.Input
	Critical   bool
}

type Extensions map[string]ParsedExtension
type ParsedBasicConstraints struct {
	IsCA, HasPathLen bool
	PathLen          uint8
}

type AuthorityInfoAccessDescription struct{ AccessMethodOID, AccessLocation der.Input }
type ParsedDistributionPoint struct {
	DistributionPointFullname                                    *GeneralNames
	DistributionPointNameRelativeToCRLIssuer, Reasons, CRLIssuer *der.Input
}

type ParsedAuthorityKeyIdentifier struct{ KeyIdentifier, AuthorityCertIssuer, AuthorityCertSerialNumber *der.Input }

func isSequenceTLV(in der.Input) bool {
	parser := der.NewParser(in)
	var unusedSequenceParser der.Parser
	if !parser.ReadSequence(&unusedSequenceParser) {
		return false
	}
	return !parser.HasMore()
}

func readSequenceTLV(parser *der.Parser, out *der.Input) bool {
	return parser.ReadRawTLV(out) && isSequenceTLV(*out)
}

func parseVersion(in der.Input, version *CertificateVersion) bool {
	parser := der.NewParser(in)
	var version64 uint64
	if !parser.ReadUint64(&version64) {
		return false
	}
	switch version64 {
	case 0:
		*version = V1
	case 1:
		*version = V2
	case 2:
		*version = V3
	default:
		return false
	}
	return !parser.HasMore()
}

func bitStringIsAllZeros(bits der.BitString) bool {
	for _, b := range bits.Bytes() {
		if b != 0 {
			return false
		}
	}
	return true
}

func parseDistributionPointName(dpName der.Input, distributionPoint *ParsedDistributionPoint) bool {
	parser := der.NewParser(dpName)
	var derFullName *der.Input
	if !parser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &derFullName) {
		return false
	}
	if derFullName != nil {
		var errors CertErrors
		distributionPoint.DistributionPointFullname = CreateGeneralNamesFromValue(*derFullName, &errors)
		if distributionPoint.DistributionPointFullname == nil {
			return false
		}
		return !parser.HasMore()
	}
	if !parser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|1, &distributionPoint.DistributionPointNameRelativeToCRLIssuer) {
		return false
	}
	if distributionPoint.DistributionPointNameRelativeToCRLIssuer != nil {
		return !parser.HasMore()
	}
	return false
}

func parseAndAddDistributionPoint(parser *der.Parser, distributionPoints *[]ParsedDistributionPoint) bool {
	var distributionPoint ParsedDistributionPoint
	var distribPointParser der.Parser
	if !parser.ReadSequence(&distribPointParser) {
		return false
	}
	var distributionPointName *der.Input
	if !distribPointParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &distributionPointName) {
		return false
	}
	if distributionPointName != nil && !parseDistributionPointName(*distributionPointName, &distributionPoint) {
		return false
	}
	if !distribPointParser.ReadOptionalTagValue(bs.ContextSpecific|1, &distributionPoint.Reasons) {
		return false
	}
	if !distribPointParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|2, &distributionPoint.CRLIssuer) {
		return false
	}
	if distributionPointName == nil && distributionPoint.CRLIssuer == nil {
		return false
	}
	if distribPointParser.HasMore() {
		return false
	}
	*distributionPoints = append(*distributionPoints, distributionPoint)
	return true
}

func VerifySerialNumber(value der.Input, warningsOnly bool, errors *CertErrors) bool {
	severity := SeverityHigh
	if warningsOnly {
		severity = SeverityWarning
	}
	var negative bool
	if !der.IsValidInteger(value, &negative) {
		errors.Add(severity, kSerialNumberNotValidInteger, nil)
		return false
	}
	if negative {
		errors.AddWarning(kSerialNumberIsNegative)
	}
	if len(value) == 1 && value[0] == 0 {
		errors.AddWarning(kSerialNumberIsZero)
	}
	if len(value) > 20 {
		errors.AddWarning(kSerialNumberLengthOver20, CreateCertErrorParams1SizeT("length", uint64(len(value))))
	}
	return true
}

func ReadUTCOrGeneralizedTime(parser *der.Parser, out *der.GeneralizedTime) bool {
	var value der.Input
	var tag bs.Tag
	if !parser.ReadTagAndValue(&tag, &value) {
		return false
	}
	if tag == bs.UTCTime {
		return der.ParseUTCTime(value, out)
	}
	if tag == bs.GeneralizedTime {
		return der.ParseGeneralizedTime(value, out)
	}
	return false
}

func ParseValidity(validityTLV der.Input, notBefore, notAfter *der.GeneralizedTime) bool {
	parser := der.NewParser(validityTLV)
	var validityParser der.Parser
	if !parser.ReadSequence(&validityParser) {
		return false
	}
	if !ReadUTCOrGeneralizedTime(&validityParser, notBefore) {
		return false
	}
	if !ReadUTCOrGeneralizedTime(&validityParser, notAfter) {
		return false
	}
	if parser.HasMore() {
		return false
	}
	if validityParser.HasMore() {
		return false
	}
	return true
}

func ParseCertificate(certificateTLV der.Input, outTbsCertificateTLV, outSignatureAlgorithmTLV *der.Input,
	outSignatureValue *der.BitString, outErrors *CertErrors) bool {
	if outErrors == nil {
		outErrors = new(CertErrors)
	}
	parser := der.NewParser(certificateTLV)
	var certificateParser der.Parser
	if !parser.ReadSequence(&certificateParser) {
		outErrors.AddError(kCertificateNotSequence)
		return false
	}
	if !readSequenceTLV(&certificateParser, outTbsCertificateTLV) {
		outErrors.AddError(kTbsCertificateNotSequence)
		return false
	}
	if !readSequenceTLV(&certificateParser, outSignatureAlgorithmTLV) {
		outErrors.AddError(kSignatureAlgorithmNotSequence)
		return false
	}
	signatureValue, ok := certificateParser.ReadBitString()
	if !ok {
		outErrors.AddError(kSignatureValueNotBitString)
		return false
	}
	*outSignatureValue = signatureValue
	if certificateParser.HasMore() {
		outErrors.AddError(kUnconsumedDataInsideCertificateSequence)
		return false
	}
	if parser.HasMore() {
		outErrors.AddError(kUnconsumedDataAfterCertificateSequence)
		return false
	}
	return true
}

func ParseTbsCertificate(tbsTLV der.Input, options ParseCertificateOptions, out *ParsedTbsCertificate, errors *CertErrors) bool {
	if errors == nil {
		errors = new(CertErrors)
	}
	parser := der.NewParser(tbsTLV)
	var tbsParser der.Parser
	if !parser.ReadSequence(&tbsParser) {
		errors.AddError(kTbsNotSequence)
		return false
	}
	var version *der.Input
	if !tbsParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &version) {
		errors.AddError(kFailedReadingVersion)
		return false
	}
	if version != nil {
		if !parseVersion(*version, &out.Version) {
			errors.AddError(kFailedParsingVersion)
			return false
		}
		if out.Version == V1 {
			errors.AddError(kVersionExplicitlyV1)
			return false
		}
	} else {
		out.Version = V1
	}
	if !tbsParser.ReadTag(bs.Integer, &out.SerialNumber) {
		errors.AddError(kFailedReadingSerialNumber)
		return false
	}
	if !VerifySerialNumber(out.SerialNumber, options.AllowInvalidSerialNumbers, errors) {
		if !options.AllowInvalidSerialNumbers {
			return false
		}
	}
	if !readSequenceTLV(&tbsParser, &out.SignatureAlgorithmTLV) {
		errors.AddError(kFailedReadingSignatureValue)
		return false
	}
	if !readSequenceTLV(&tbsParser, &out.IssuerTLV) {
		errors.AddError(kFailedReadingIssuer)
		return false
	}
	if !tbsParser.ReadRawTLV(&out.ValidityTLV) {
		errors.AddError(kFailedReadingValidity)
		return false
	}
	if !ParseValidity(out.ValidityTLV, &out.ValidityNotBefore, &out.ValidityNotAfter) {
		errors.AddError(kFailedParsingValidity)
		return false
	}
	if !readSequenceTLV(&tbsParser, &out.SubjectTLV) {
		errors.AddError(kFailedReadingSubject)
		return false
	}
	if !readSequenceTLV(&tbsParser, &out.SPKITLV) {
		errors.AddError(kFailedReadingSpki)
		return false
	}
	out.BytesAfterSPKI = tbsParser.RemainingBytes()
	var issuerUniqueID *der.Input
	if !tbsParser.ReadOptionalTagValue(bs.ContextSpecific|1, &issuerUniqueID) {
		errors.AddError(kFailedReadingIssuerUniqueId)
		return false
	}
	if issuerUniqueID != nil {
		bits, ok := der.ParseBitString(*issuerUniqueID)
		if !ok {
			out.IssuerUniqueID = nil
			errors.AddError(kFailedParsingIssuerUniqueId)
			return false
		}
		out.IssuerUniqueID = &bits
		if out.Version != V2 && out.Version != V3 {
			errors.AddError(kIssuerUniqueIdNotExpected)
			return false
		}
	}
	var subjectUniqueID *der.Input
	if !tbsParser.ReadOptionalTagValue(bs.ContextSpecific|2, &subjectUniqueID) {
		errors.AddError(kFailedReadingSubjectUniqueId)
		return false
	}
	if subjectUniqueID != nil {
		bits, ok := der.ParseBitString(*subjectUniqueID)
		if !ok {
			out.SubjectUniqueID = nil
			errors.AddError(kFailedParsingSubjectUniqueId)
			return false
		}
		out.SubjectUniqueID = &bits
		if out.Version != V2 && out.Version != V3 {
			errors.AddError(kSubjectUniqueIdNotExpected)
			return false
		}
	}
	if !tbsParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|3, &out.ExtensionsTLV) {
		errors.AddError(kFailedReadingExtensions)
		return false
	}
	if out.ExtensionsTLV != nil {
		if !isSequenceTLV(*out.ExtensionsTLV) {
			errors.AddError(kFailedReadingExtensions)
			return false
		}
		if out.Version != V3 {
			errors.AddError(kUnexpectedExtensions)
			return false
		}
	}
	if tbsParser.HasMore() {
		errors.AddError(kUnconsumedDataInsideTbsCertificateSequence)
		return false
	}
	if parser.HasMore() {
		return false
	}
	return true
}

func ParseExtension(extensionTLV der.Input, out *ParsedExtension) bool {
	parser := der.NewParser(extensionTLV)
	var extensionParser der.Parser
	if !parser.ReadSequence(&extensionParser) {
		return false
	}
	if !extensionParser.ReadTag(bs.Object, &out.OID) {
		return false
	}
	out.Critical = false
	var hasCritical bool
	var critical der.Input
	if !extensionParser.ReadOptionalTag(bs.Boolean, &critical, &hasCritical) {
		return false
	}
	if hasCritical {
		if !der.ParseBool(critical, &out.Critical) {
			return false
		}
		if !out.Critical {
			return false
		}
	}
	if !extensionParser.ReadTag(bs.OctetString, &out.Value) {
		return false
	}
	if extensionParser.HasMore() {
		return false
	}
	if parser.HasMore() {
		return false
	}
	return true
}

func ParseExtensions(extensionsTLV der.Input, extensions *Extensions) bool {
	parser := der.NewParser(extensionsTLV)
	var extensionsParser der.Parser
	if !parser.ReadSequence(&extensionsParser) {
		return false
	}
	if !extensionsParser.HasMore() {
		return false
	}
	*extensions = make(Extensions)
	for extensionsParser.HasMore() {
		var extension ParsedExtension
		var extensionTLV der.Input
		if !extensionsParser.ReadRawTLV(&extensionTLV) {
			return false
		}
		if !ParseExtension(extensionTLV, &extension) {
			return false
		}
		k := string(extension.OID)
		if _, exists := (*extensions)[k]; exists {
			return false
		}
		(*extensions)[k] = extension
	}
	if parser.HasMore() {
		return false
	}
	return true
}

func ConsumeExtension(oid der.Input, unconsumedExtensions Extensions, extension *ParsedExtension) bool {
	ext, ok := unconsumedExtensions[string(oid)]
	if !ok {
		return false
	}
	*extension = ext
	delete(unconsumedExtensions, string(oid))
	return true
}

// Extension identifiers used by net/cert, from pki/parse_certificate.h.
const (
	SubjectAltNameOID        = kSubjectAltNameOid
	CRLDistributionPointsOID = kCrlDistributionPointsOid
)

func ParseBasicConstraints(basicConstraintsTLV der.Input, out *ParsedBasicConstraints) bool {
	parser := der.NewParser(basicConstraintsTLV)
	var sequenceParser der.Parser
	if !parser.ReadSequence(&sequenceParser) {
		return false
	}
	out.IsCA = false
	var hasCA bool
	var ca der.Input
	if !sequenceParser.ReadOptionalTag(bs.Boolean, &ca, &hasCA) {
		return false
	}
	if hasCA {
		if !der.ParseBool(ca, &out.IsCA) {
			return false
		}
	}
	var encodedPathLen der.Input
	if !sequenceParser.ReadOptionalTag(bs.Integer, &encodedPathLen, &out.HasPathLen) {
		return false
	}
	if out.HasPathLen {
		if !der.ParseUint8(encodedPathLen, &out.PathLen) {
			return false
		}
	} else {
		out.PathLen = 0
	}
	if sequenceParser.HasMore() {
		return false
	}
	if parser.HasMore() {
		return false
	}
	return true
}

func ParseKeyUsage(keyUsageTLV der.Input, keyUsage *der.BitString) bool {
	parser := der.NewParser(keyUsageTLV)
	keyUsageInternal, ok := parser.ReadBitString()
	if !ok {
		return false
	}
	if parser.HasMore() {
		return false
	}
	if bitStringIsAllZeros(keyUsageInternal) {
		return false
	}
	*keyUsage = keyUsageInternal
	return true
}

func ParseAuthorityInfoAccess(authorityInfoAccessTLV der.Input, outAccessDescriptions *[]AuthorityInfoAccessDescription) bool {
	parser := der.NewParser(authorityInfoAccessTLV)
	*outAccessDescriptions = nil
	var sequenceParser der.Parser
	if !parser.ReadSequence(&sequenceParser) {
		return false
	}
	if !sequenceParser.HasMore() {
		return false
	}
	for sequenceParser.HasMore() {
		var accessDescription AuthorityInfoAccessDescription
		var accessDescriptionSequenceParser der.Parser
		if !sequenceParser.ReadSequence(&accessDescriptionSequenceParser) {
			return false
		}
		if !accessDescriptionSequenceParser.ReadTag(bs.Object, &accessDescription.AccessMethodOID) {
			return false
		}
		if !accessDescriptionSequenceParser.ReadRawTLV(&accessDescription.AccessLocation) {
			return false
		}
		if accessDescriptionSequenceParser.HasMore() {
			return false
		}
		*outAccessDescriptions = append(*outAccessDescriptions, accessDescription)
	}
	return true
}

func ParseAuthorityInfoAccessURIs(authorityInfoAccessTLV der.Input, outCAIssuersURIs, outOCSPURIs *[]string) bool {
	var accessDescriptions []AuthorityInfoAccessDescription
	if !ParseAuthorityInfoAccess(authorityInfoAccessTLV, &accessDescriptions) {
		return false
	}
	for _, accessDescription := range accessDescriptions {
		accessLocationParser := der.NewParser(accessDescription.AccessLocation)
		var accessLocationTag bs.Tag
		var accessLocationValue der.Input
		if !accessLocationParser.ReadTagAndValue(&accessLocationTag, &accessLocationValue) {
			return false
		}
		if accessLocationTag == bs.ContextSpecific|6 {
			uri := string(accessLocationValue)
			if !IsASCII(uri) {
				return false
			}
			if string(accessDescription.AccessMethodOID) == kAdCaIssuersOid {
				*outCAIssuersURIs = append(*outCAIssuersURIs, uri)
			} else if string(accessDescription.AccessMethodOID) == kAdOcspOid {
				*outOCSPURIs = append(*outOCSPURIs, uri)
			}
		}
	}
	return true
}

func ParseCrlDistributionPoints(extensionValue der.Input, distributionPoints *[]ParsedDistributionPoint) bool {
	*distributionPoints = nil
	extensionValueParser := der.NewParser(extensionValue)
	var distributionPointsParser der.Parser
	if !extensionValueParser.ReadSequence(&distributionPointsParser) {
		return false
	}
	if extensionValueParser.HasMore() {
		return false
	}
	if !distributionPointsParser.HasMore() {
		return false
	}
	for distributionPointsParser.HasMore() {
		if !parseAndAddDistributionPoint(&distributionPointsParser, distributionPoints) {
			return false
		}
	}
	return true
}

func ParseAuthorityKeyIdentifier(extensionValue der.Input, authorityKeyIdentifier *ParsedAuthorityKeyIdentifier) bool {
	extensionValueParser := der.NewParser(extensionValue)
	var akiParser der.Parser
	if !extensionValueParser.ReadSequence(&akiParser) {
		return false
	}
	if extensionValueParser.HasMore() {
		return false
	}
	if !akiParser.ReadOptionalTagValue(bs.ContextSpecific|0, &authorityKeyIdentifier.KeyIdentifier) {
		return false
	}
	if !akiParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|1, &authorityKeyIdentifier.AuthorityCertIssuer) {
		return false
	}
	if !akiParser.ReadOptionalTagValue(bs.ContextSpecific|2, &authorityKeyIdentifier.AuthorityCertSerialNumber) {
		return false
	}
	if (authorityKeyIdentifier.AuthorityCertIssuer != nil) != (authorityKeyIdentifier.AuthorityCertSerialNumber != nil) {
		return false
	}
	if akiParser.HasMore() {
		return false
	}
	return true
}

func ParseSubjectKeyIdentifier(extensionValue der.Input, subjectKeyIdentifier *der.Input) bool {
	extensionValueParser := der.NewParser(extensionValue)
	if !extensionValueParser.ReadTag(bs.OctetString, subjectKeyIdentifier) {
		return false
	}
	if extensionValueParser.HasMore() {
		return false
	}
	return true
}
