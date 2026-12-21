// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/certificate_policies.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"sort"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

const AnyPolicyOID = kAnyPolicyOid

type PolicyQualifierInfo struct{ QualifierOID, QualifierTLV der.Input }
type PolicyInformation struct {
	PolicyOID        der.Input
	PolicyQualifiers []PolicyQualifierInfo
}

type ParsedPolicyConstraints struct{ RequireExplicitPolicy, InhibitPolicyMapping *uint8 }
type ParsedPolicyMapping struct{ IssuerDomainPolicy, SubjectDomainPolicy der.Input }

func parsePolicyQualifiers(restrictToKnownQualifiers bool, policyQualifiersSequenceParser *der.Parser,
	policyQualifiers *[]PolicyQualifierInfo, errors *CertErrors) bool {
	if errors == nil {
		panic("parsePolicyQualifiers: nil output")
	}
	if !policyQualifiersSequenceParser.HasMore() {
		errors.AddError(kPolicyQualifiersEmptySequence)
		return false
	}
	for policyQualifiersSequenceParser.HasMore() {
		var policyInformationParser der.Parser
		if !policyQualifiersSequenceParser.ReadSequence(&policyInformationParser) {
			return false
		}
		var qualifierOID der.Input
		if !policyInformationParser.ReadTag(bs.Object, &qualifierOID) {
			return false
		}
		if restrictToKnownQualifiers &&
			!qualifierOID.Equal(der.Input(kCpsPointerId)) &&
			!qualifierOID.Equal(der.Input(kUserNoticeId)) {
			errors.AddError(kUnknownPolicyQualifierOid, CreateCertErrorParams1Der("oid", qualifierOID))
			return false
		}

		var qualifierTLV der.Input
		if !policyInformationParser.ReadRawTLV(&qualifierTLV) {
			errors.AddError(kMissingQualifier)
			return false
		}
		if policyInformationParser.HasMore() {
			errors.AddError(kPolicyQualifierInfoTrailingData)
			return false
		}
		if policyQualifiers != nil {
			*policyQualifiers = append(*policyQualifiers, PolicyQualifierInfo{qualifierOID, qualifierTLV})
		}
	}
	return true
}

func parseCertificatePoliciesExtensionImpl(extensionValue der.Input, failParsingUnknownQualifierOIDs bool,
	policyOIDs *[]der.Input, policyInformations *[]PolicyInformation, errors *CertErrors) bool {
	if policyOIDs == nil || errors == nil {
		panic("parseCertificatePoliciesExtensionImpl: nil output")
	}
	extensionParser := der.NewParser(extensionValue)
	var policiesSequenceParser der.Parser
	if !extensionParser.ReadSequence(&policiesSequenceParser) {
		return false
	}
	if extensionParser.HasMore() {
		return false
	}
	if !policiesSequenceParser.HasMore() {
		errors.AddError(kPoliciesEmptySequence)
		return false
	}
	*policyOIDs = (*policyOIDs)[:0]
	if policyInformations != nil {
		*policyInformations = (*policyInformations)[:0]
	}

	for policiesSequenceParser.HasMore() {
		var policyInformationParser der.Parser
		if !policiesSequenceParser.ReadSequence(&policyInformationParser) {
			return false
		}

		var policyOID der.Input
		if !policyInformationParser.ReadTag(bs.Object, &policyOID) {
			return false
		}
		*policyOIDs = append(*policyOIDs, policyOID)
		var policyQualifiers *[]PolicyQualifierInfo
		if policyInformations != nil {
			*policyInformations = append(*policyInformations, PolicyInformation{PolicyOID: policyOID})
			policyQualifiers = &(*policyInformations)[len(*policyInformations)-1].PolicyQualifiers
		}
		if !policyInformationParser.HasMore() {
			continue
		}
		var policyQualifiersSequenceParser der.Parser
		if !policyInformationParser.ReadSequence(&policyQualifiersSequenceParser) {
			return false
		}
		if policyInformationParser.HasMore() {
			errors.AddError(kPolicyInformationTrailingData)
			return false
		}
		if !parsePolicyQualifiers(failParsingUnknownQualifierOIDs || policyOID.Equal(der.Input(kAnyPolicyOid)),
			&policyQualifiersSequenceParser, policyQualifiers, errors) {
			errors.AddError(kFailedParsingPolicyQualifiers)
			return false
		}
	}

	// Sort only the OID list. PolicyInformation retains certificate order.
	oids := *policyOIDs
	sort.Slice(oids, func(i, j int) bool { return oids[i].Less(oids[j]) })
	for i := 0; i+1 < len(oids); i++ {
		if oids[i].Equal(oids[i+1]) {
			errors.AddError(kPoliciesDuplicateOid, CreateCertErrorParams1Der("oid", oids[i]))
			return false
		}
	}
	return true
}

func ParseCertificatePoliciesExtension(extensionValue der.Input, policies *[]PolicyInformation, errors *CertErrors) bool {
	var unusedPolicyOIDs []der.Input
	return parseCertificatePoliciesExtensionImpl(extensionValue, false, &unusedPolicyOIDs, policies, errors)
}

func ParseCertificatePoliciesExtensionOids(extensionValue der.Input, failParsingUnknownQualifierOIDs bool,
	policyOIDs *[]der.Input, errors *CertErrors) bool {
	return parseCertificatePoliciesExtensionImpl(extensionValue, failParsingUnknownQualifierOIDs, policyOIDs, nil, errors)
}

func ParsePolicyConstraints(policyConstraintsTLV der.Input, out *ParsedPolicyConstraints) bool {
	parser := der.NewParser(policyConstraintsTLV)
	var sequenceParser der.Parser
	if !parser.ReadSequence(&sequenceParser) {
		return false
	}
	if !sequenceParser.HasMore() {
		return false
	}

	var requireValue *der.Input
	if !sequenceParser.ReadOptionalTagValue(bs.ContextSpecific|0, &requireValue) {
		return false
	}
	if requireValue != nil {
		var requireExplicitPolicy uint8
		if !der.ParseUint8(*requireValue, &requireExplicitPolicy) {
			return false
		}
		out.RequireExplicitPolicy = &requireExplicitPolicy
	}

	var inhibitValue *der.Input
	if !sequenceParser.ReadOptionalTagValue(bs.ContextSpecific|1, &inhibitValue) {
		return false
	}
	if inhibitValue != nil {
		var inhibitPolicyMapping uint8
		if !der.ParseUint8(*inhibitValue, &inhibitPolicyMapping) {
			return false
		}
		out.InhibitPolicyMapping = &inhibitPolicyMapping
	}
	if sequenceParser.HasMore() || parser.HasMore() {
		return false
	}
	return true
}

func ParseInhibitAnyPolicy(inhibitAnyPolicyTLV der.Input) *uint8 {
	parser := der.NewParser(inhibitAnyPolicyTLV)
	var numCerts uint8
	if !parser.ReadUint8(&numCerts) {
		return nil
	}
	if parser.HasMore() {
		return nil
	}
	return &numCerts
}

func ParsePolicyMappings(policyMappingsTLV der.Input, mappings *[]ParsedPolicyMapping) bool {
	*mappings = (*mappings)[:0]
	parser := der.NewParser(policyMappingsTLV)
	var sequenceParser der.Parser
	if !parser.ReadSequence(&sequenceParser) {
		return false
	}
	if !sequenceParser.HasMore() {
		return false
	}
	for sequenceParser.HasMore() {
		var mappingParser der.Parser
		if !sequenceParser.ReadSequence(&mappingParser) {
			return false
		}
		var mapping ParsedPolicyMapping
		if !mappingParser.ReadTag(bs.Object, &mapping.IssuerDomainPolicy) {
			return false
		}
		if !mappingParser.ReadTag(bs.Object, &mapping.SubjectDomainPolicy) {
			return false
		}
		if mappingParser.HasMore() {
			return false
		}
		*mappings = append(*mappings, mapping)
	}
	if parser.HasMore() {
		return false
	}
	return true
}
