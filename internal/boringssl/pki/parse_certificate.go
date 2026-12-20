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
	p := der.NewParser(in)
	var unused der.Parser
	if !p.ReadSequence(&unused) {
		return false
	}
	return !p.HasMore()
}

func readSequenceTLV(p *der.Parser, out *der.Input) bool {
	return p.ReadRawTLV(out) && isSequenceTLV(*out)
}

func parseVersion(in der.Input, version *CertificateVersion) bool {
	p := der.NewParser(in)
	var v uint64
	if !p.ReadUint64(&v) {
		return false
	}
	switch v {
	case 0:
		*version = V1
	case 1:
		*version = V2
	case 2:
		*version = V3
	default:
		return false
	}
	return !p.HasMore()
}

func bitStringIsAllZeros(bits der.BitString) bool {
	for _, b := range bits.Bytes() {
		if b != 0 {
			return false
		}
	}
	return true
}

func parseDistributionPointName(name der.Input, dp *ParsedDistributionPoint) bool {
	p := der.NewParser(name)
	var full *der.Input
	if !p.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &full) {
		return false
	}
	if full != nil {
		var errors CertErrors
		dp.DistributionPointFullname = CreateGeneralNamesFromValue(*full, &errors)
		if dp.DistributionPointFullname == nil {
			return false
		}
		return !p.HasMore()
	}
	if !p.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|1, &dp.DistributionPointNameRelativeToCRLIssuer) {
		return false
	}
	if dp.DistributionPointNameRelativeToCRLIssuer != nil {
		return !p.HasMore()
	}
	return false
}

func parseAndAddDistributionPoint(p *der.Parser, out *[]ParsedDistributionPoint) bool {
	var dp ParsedDistributionPoint
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	var name *der.Input
	if !seq.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &name) {
		return false
	}
	if name != nil && !parseDistributionPointName(*name, &dp) {
		return false
	}
	if !seq.ReadOptionalTagValue(bs.ContextSpecific|1, &dp.Reasons) {
		return false
	}
	if !seq.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|2, &dp.CRLIssuer) {
		return false
	}
	if name == nil && dp.CRLIssuer == nil {
		return false
	}
	if seq.HasMore() {
		return false
	}
	*out = append(*out, dp)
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

func ReadUTCOrGeneralizedTime(p *der.Parser, out *der.GeneralizedTime) bool {
	var value der.Input
	var tag bs.Tag
	if !p.ReadTagAndValue(&tag, &value) {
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

func ParseValidity(tlv der.Input, before, after *der.GeneralizedTime) bool {
	p := der.NewParser(tlv)
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	if !ReadUTCOrGeneralizedTime(&seq, before) {
		return false
	}
	if !ReadUTCOrGeneralizedTime(&seq, after) {
		return false
	}
	if p.HasMore() {
		return false
	}
	if seq.HasMore() {
		return false
	}
	return true
}

func ParseCertificate(tlv der.Input, tbs, algorithm *der.Input, signature *der.BitString, errors *CertErrors) bool {
	if errors == nil {
		errors = new(CertErrors)
	}
	p := der.NewParser(tlv)
	var cert der.Parser
	if !p.ReadSequence(&cert) {
		errors.AddError(kCertificateNotSequence)
		return false
	}
	if !readSequenceTLV(&cert, tbs) {
		errors.AddError(kTbsCertificateNotSequence)
		return false
	}
	if !readSequenceTLV(&cert, algorithm) {
		errors.AddError(kSignatureAlgorithmNotSequence)
		return false
	}
	value, ok := cert.ReadBitString()
	if !ok {
		errors.AddError(kSignatureValueNotBitString)
		return false
	}
	*signature = value
	if cert.HasMore() {
		errors.AddError(kUnconsumedDataInsideCertificateSequence)
		return false
	}
	if p.HasMore() {
		errors.AddError(kUnconsumedDataAfterCertificateSequence)
		return false
	}
	return true
}

func ParseTbsCertificate(tlv der.Input, options ParseCertificateOptions, out *ParsedTbsCertificate, errors *CertErrors) bool {
	if errors == nil {
		errors = new(CertErrors)
	}
	p := der.NewParser(tlv)
	var tbs der.Parser
	if !p.ReadSequence(&tbs) {
		errors.AddError(kTbsNotSequence)
		return false
	}
	var version *der.Input
	if !tbs.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &version) {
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
	if !tbs.ReadTag(bs.Integer, &out.SerialNumber) {
		errors.AddError(kFailedReadingSerialNumber)
		return false
	}
	if !VerifySerialNumber(out.SerialNumber, options.AllowInvalidSerialNumbers, errors) {
		if !options.AllowInvalidSerialNumbers {
			return false
		}
	}
	if !readSequenceTLV(&tbs, &out.SignatureAlgorithmTLV) {
		errors.AddError(kFailedReadingSignatureValue)
		return false
	}
	if !readSequenceTLV(&tbs, &out.IssuerTLV) {
		errors.AddError(kFailedReadingIssuer)
		return false
	}
	if !tbs.ReadRawTLV(&out.ValidityTLV) {
		errors.AddError(kFailedReadingValidity)
		return false
	}
	if !ParseValidity(out.ValidityTLV, &out.ValidityNotBefore, &out.ValidityNotAfter) {
		errors.AddError(kFailedParsingValidity)
		return false
	}
	if !readSequenceTLV(&tbs, &out.SubjectTLV) {
		errors.AddError(kFailedReadingSubject)
		return false
	}
	if !readSequenceTLV(&tbs, &out.SPKITLV) {
		errors.AddError(kFailedReadingSpki)
		return false
	}
	out.BytesAfterSPKI = tbs.RemainingBytes()
	var issuerID *der.Input
	if !tbs.ReadOptionalTagValue(bs.ContextSpecific|1, &issuerID) {
		errors.AddError(kFailedReadingIssuerUniqueId)
		return false
	}
	if issuerID != nil {
		bits, ok := der.ParseBitString(*issuerID)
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
	var subjectID *der.Input
	if !tbs.ReadOptionalTagValue(bs.ContextSpecific|2, &subjectID) {
		errors.AddError(kFailedReadingSubjectUniqueId)
		return false
	}
	if subjectID != nil {
		bits, ok := der.ParseBitString(*subjectID)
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
	if !tbs.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|3, &out.ExtensionsTLV) {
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
	if tbs.HasMore() {
		errors.AddError(kUnconsumedDataInsideTbsCertificateSequence)
		return false
	}
	if p.HasMore() {
		return false
	}
	return true
}

func ParseExtension(tlv der.Input, out *ParsedExtension) bool {
	p := der.NewParser(tlv)
	var ext der.Parser
	if !p.ReadSequence(&ext) {
		return false
	}
	if !ext.ReadTag(bs.Object, &out.OID) {
		return false
	}
	out.Critical = false
	var present bool
	var critical der.Input
	if !ext.ReadOptionalTag(bs.Boolean, &critical, &present) {
		return false
	}
	if present {
		if !der.ParseBool(critical, &out.Critical) {
			return false
		}
		if !out.Critical {
			return false
		}
	}
	if !ext.ReadTag(bs.OctetString, &out.Value) {
		return false
	}
	if ext.HasMore() {
		return false
	}
	if p.HasMore() {
		return false
	}
	return true
}

func ParseExtensions(tlv der.Input, out *Extensions) bool {
	p := der.NewParser(tlv)
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	if !seq.HasMore() {
		return false
	}
	*out = make(Extensions)
	for seq.HasMore() {
		var ext ParsedExtension
		var raw der.Input
		if !seq.ReadRawTLV(&raw) {
			return false
		}
		if !ParseExtension(raw, &ext) {
			return false
		}
		k := string(ext.OID)
		if _, exists := (*out)[k]; exists {
			return false
		}
		(*out)[k] = ext
	}
	if p.HasMore() {
		return false
	}
	return true
}

func ConsumeExtension(oid der.Input, unconsumed Extensions, out *ParsedExtension) bool {
	ext, ok := unconsumed[string(oid)]
	if !ok {
		return false
	}
	*out = ext
	delete(unconsumed, string(oid))
	return true
}

// Extension identifiers used by net/cert, from pki/parse_certificate.h.
const (
	SubjectAltNameOID        = kSubjectAltNameOid
	CRLDistributionPointsOID = kCrlDistributionPointsOid
)

func ParseBasicConstraints(tlv der.Input, out *ParsedBasicConstraints) bool {
	p := der.NewParser(tlv)
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	out.IsCA = false
	var present bool
	var ca der.Input
	if !seq.ReadOptionalTag(bs.Boolean, &ca, &present) {
		return false
	}
	if present {
		if !der.ParseBool(ca, &out.IsCA) {
			return false
		}
	}
	var pathLen der.Input
	if !seq.ReadOptionalTag(bs.Integer, &pathLen, &out.HasPathLen) {
		return false
	}
	if out.HasPathLen {
		if !der.ParseUint8(pathLen, &out.PathLen) {
			return false
		}
	} else {
		out.PathLen = 0
	}
	if seq.HasMore() {
		return false
	}
	if p.HasMore() {
		return false
	}
	return true
}

func ParseKeyUsage(tlv der.Input, out *der.BitString) bool {
	p := der.NewParser(tlv)
	bits, ok := p.ReadBitString()
	if !ok {
		return false
	}
	if p.HasMore() {
		return false
	}
	if bitStringIsAllZeros(bits) {
		return false
	}
	*out = bits
	return true
}

func ParseAuthorityInfoAccess(tlv der.Input, out *[]AuthorityInfoAccessDescription) bool {
	p := der.NewParser(tlv)
	*out = nil
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	if !seq.HasMore() {
		return false
	}
	for seq.HasMore() {
		var desc AuthorityInfoAccessDescription
		var item der.Parser
		if !seq.ReadSequence(&item) {
			return false
		}
		if !item.ReadTag(bs.Object, &desc.AccessMethodOID) {
			return false
		}
		if !item.ReadRawTLV(&desc.AccessLocation) {
			return false
		}
		if item.HasMore() {
			return false
		}
		*out = append(*out, desc)
	}
	return true
}

func ParseAuthorityInfoAccessURIs(tlv der.Input, issuers, ocsp *[]string) bool {
	var descriptions []AuthorityInfoAccessDescription
	if !ParseAuthorityInfoAccess(tlv, &descriptions) {
		return false
	}
	for _, desc := range descriptions {
		p := der.NewParser(desc.AccessLocation)
		var tag bs.Tag
		var value der.Input
		if !p.ReadTagAndValue(&tag, &value) {
			return false
		}
		if tag == bs.ContextSpecific|6 {
			uri := string(value)
			if !IsASCII(uri) {
				return false
			}
			if string(desc.AccessMethodOID) == kAdCaIssuersOid {
				*issuers = append(*issuers, uri)
			} else if string(desc.AccessMethodOID) == kAdOcspOid {
				*ocsp = append(*ocsp, uri)
			}
		}
	}
	return true
}

func ParseCrlDistributionPoints(value der.Input, out *[]ParsedDistributionPoint) bool {
	*out = nil
	p := der.NewParser(value)
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	if p.HasMore() {
		return false
	}
	if !seq.HasMore() {
		return false
	}
	for seq.HasMore() {
		if !parseAndAddDistributionPoint(&seq, out) {
			return false
		}
	}
	return true
}

func ParseAuthorityKeyIdentifier(value der.Input, out *ParsedAuthorityKeyIdentifier) bool {
	p := der.NewParser(value)
	var seq der.Parser
	if !p.ReadSequence(&seq) {
		return false
	}
	if p.HasMore() {
		return false
	}
	if !seq.ReadOptionalTagValue(bs.ContextSpecific|0, &out.KeyIdentifier) {
		return false
	}
	if !seq.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|1, &out.AuthorityCertIssuer) {
		return false
	}
	if !seq.ReadOptionalTagValue(bs.ContextSpecific|2, &out.AuthorityCertSerialNumber) {
		return false
	}
	if (out.AuthorityCertIssuer != nil) != (out.AuthorityCertSerialNumber != nil) {
		return false
	}
	if seq.HasMore() {
		return false
	}
	return true
}

func ParseSubjectKeyIdentifier(value der.Input, out *der.Input) bool {
	p := der.NewParser(value)
	if !p.ReadTag(bs.OctetString, out) {
		return false
	}
	if p.HasMore() {
		return false
	}
	return true
}
