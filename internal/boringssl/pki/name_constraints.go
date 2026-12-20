// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/name_constraints.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"strings"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

const supportedNameTypes = GeneralNameRFC822Name | GeneralNameDNSName | GeneralNameDirectoryName | GeneralNameIPAddress

type wildcardMatchType int

const (
	wildcardPartialMatch wildcardMatchType = iota
	wildcardFullMatch
)

func dnsNameMatches(name, dnsConstraint string, wildcardMatching wildcardMatchType) bool {
	if dnsConstraint == "" {
		return true
	}
	if len(name) > 0 && name[len(name)-1] == '.' {
		name = name[:len(name)-1]
	}
	if len(dnsConstraint) > 0 && dnsConstraint[len(dnsConstraint)-1] == '.' {
		dnsConstraint = dnsConstraint[:len(dnsConstraint)-1]
	}

	if wildcardMatching == wildcardPartialMatch && len(name) > 2 && name[0] == '*' && name[1] == '.' {
		dnsConstraintDotPos := strings.IndexByte(dnsConstraint, '.')
		if dnsConstraintDotPos != -1 {
			dnsConstraintDomain := dnsConstraint[dnsConstraintDotPos+1:]
			wildcardDomain := name[2:]
			if IsEqualNoCase(wildcardDomain, dnsConstraintDomain) {
				return true
			}
		}
	}

	if !EndsWithNoCase(name, dnsConstraint) {
		return false
	}
	if len(name) == len(dnsConstraint) {
		return true
	}
	if len(dnsConstraint) > 0 && dnsConstraint[0] == '.' {
		dnsConstraint = dnsConstraint[1:]
	}
	if len(name) > len(dnsConstraint) && name[len(name)-len(dnsConstraint)-1] == '.' {
		return true
	}
	return false
}

func parseGeneralSubtrees(value der.Input, subtrees *GeneralNames, errors *CertErrors) bool {
	if errors == nil {
		panic("parseGeneralSubtrees: nil output")
	}
	subtreesParser := der.NewParser(value)
	if !subtreesParser.HasMore() {
		return false
	}
	for subtreesParser.HasMore() {
		var subtreeParser der.Parser
		if !subtreesParser.ReadSequence(&subtreeParser) {
			return false
		}
		var baseTLV der.Input
		if !subtreeParser.ReadRawTLV(&baseTLV) {
			return false
		}
		if !ParseGeneralName(baseTLV, IPAddressAndNetmask, subtrees, errors) {
			errors.AddError(kFailedParsingGeneralName)
			return false
		}
		// The PKIX profile requires minimum to be zero (omitted) and maximum absent.
		if subtreeParser.HasMore() {
			return false
		}
	}
	return true
}

func isAlphaDigit(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

func isAllowedRfc822LocalPart(local string) bool {
	if local == "" {
		return false
	}
	for i := 0; i < len(local); i++ {
		if !isAlphaDigit(local[i]) && strings.IndexByte("!#$%&'*+-/=?^_\x60{|}~.", local[i]) < 0 {
			return false
		}
	}
	return true
}

func isAllowedRfc822Domain(domain string) bool {
	if domain == "" {
		return false
	}
	for i := 0; i < len(domain); i++ {
		c := domain[i]
		if !isAlphaDigit(c) && c != '-' && c != '.' {
			return false
		}
	}
	return true
}

type rfc822NameMatchType int

const (
	rfc822Permitted rfc822NameMatchType = iota
	rfc822Excluded
)

func rfc822NameMatches(localPart, domain, rfc822Constraint string, matchType rfc822NameMatchType, caseInsensitiveLocalPart bool) bool {
	errorValue := matchType != rfc822Permitted
	constraintComponents := SplitString(rfc822Constraint, '@')
	var constraintLocalPart, constraintDomain string
	if len(constraintComponents) == 1 {
		constraintDomain = constraintComponents[0]
	} else if len(constraintComponents) == 2 {
		constraintLocalPart = constraintComponents[0]
		if !isAllowedRfc822LocalPart(constraintLocalPart) {
			return errorValue
		}
		constraintDomain = constraintComponents[1]
	} else {
		return errorValue
	}
	if !isAllowedRfc822Domain(constraintDomain) {
		return errorValue
	}
	if constraintLocalPart != "" {
		if caseInsensitiveLocalPart {
			return IsEqualNoCase(localPart, constraintLocalPart) && IsEqualNoCase(domain, constraintDomain)
		}
		return localPart == constraintLocalPart && IsEqualNoCase(domain, constraintDomain)
	}
	if constraintDomain != "" && constraintDomain[0] == '.' {
		return EndsWithNoCase(domain, constraintDomain)
	}
	return IsEqualNoCase(domain, constraintDomain)
}

type NameConstraints struct {
	PermittedSubtrees, ExcludedSubtrees GeneralNames
	ConstrainedNameTypes                GeneralNameTypes
}

func CreateNameConstraints(value der.Input, critical bool, errors *CertErrors) *NameConstraints {
	if errors == nil {
		panic("CreateNameConstraints: nil output")
	}
	nc := new(NameConstraints)
	if !nc.parse(value, critical, errors) {
		return nil
	}
	return nc
}

func CreateNameConstraintsFromPermittedSubtrees(permitted GeneralNames) *NameConstraints {
	return &NameConstraints{ConstrainedNameTypes: permitted.PresentNameTypes, PermittedSubtrees: permitted}
}

func (n *NameConstraints) parse(extensionValue der.Input, isCritical bool, errors *CertErrors) bool {
	if errors == nil {
		panic("NameConstraints.parse: nil output")
	}
	extensionParser := der.NewParser(extensionValue)
	var sequenceParser der.Parser
	if !extensionParser.ReadSequence(&sequenceParser) {
		return false
	}
	if extensionParser.HasMore() {
		return false
	}
	mask := supportedNameTypes
	if isCritical {
		mask = GeneralNameAllTypes
	}

	var permittedSubtreesValue *der.Input
	if !sequenceParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|0, &permittedSubtreesValue) {
		return false
	}
	if permittedSubtreesValue != nil &&
		!parseGeneralSubtrees(*permittedSubtreesValue, &n.PermittedSubtrees, errors) {
		return false
	}
	n.ConstrainedNameTypes |= n.PermittedSubtrees.PresentNameTypes & mask

	var excludedSubtreesValue *der.Input
	if !sequenceParser.ReadOptionalTagValue(bs.ContextSpecific|bs.Constructed|1, &excludedSubtreesValue) {
		return false
	}
	if excludedSubtreesValue != nil &&
		!parseGeneralSubtrees(*excludedSubtreesValue, &n.ExcludedSubtrees, errors) {
		return false
	}
	n.ConstrainedNameTypes |= n.ExcludedSubtrees.PresentNameTypes & mask
	if permittedSubtreesValue == nil && excludedSubtreesValue == nil {
		return false
	}
	if sequenceParser.HasMore() {
		return false
	}
	return true
}

func (n *NameConstraints) IsPermittedCert(subjectRDNSequence der.Input, subjectAltNames *GeneralNames, errors *CertErrors) {
	const maxChecks = 1 << 20
	var nameCount, constraintCount uint
	excludedSubtrees, permittedSubtrees := &n.ExcludedSubtrees, &n.PermittedSubtrees
	if subjectAltNames != nil {
		nameCount = uint(len(subjectAltNames.RFC822Names) + len(subjectAltNames.DNSNames) +
			len(subjectAltNames.DirectoryNames) + len(subjectAltNames.IPAddresses))
		constraintCount = uint(len(excludedSubtrees.RFC822Names) + len(permittedSubtrees.RFC822Names) +
			len(excludedSubtrees.DNSNames) + len(permittedSubtrees.DNSNames) +
			len(excludedSubtrees.DirectoryNames) + len(permittedSubtrees.DirectoryNames) +
			len(excludedSubtrees.IPAddressRanges) + len(permittedSubtrees.IPAddressRanges))
	} else {
		constraintCount = uint(len(excludedSubtrees.DirectoryNames) + len(permittedSubtrees.DirectoryNames))
		nameCount = uint(len(subjectRDNSequence))
	}
	checkCount := constraintCount * nameCount
	if (constraintCount > 0 && checkCount/constraintCount != nameCount) ||
		checkCount > maxChecks {
		errors.AddError(kTooManyNameConstraintChecks)
		return
	}

	var subjectEmailAddressesToCheck []string
	if subjectAltNames == nil && n.ConstrainedNameTypes&GeneralNameRFC822Name != 0 {
		if !FindEmailAddressesInName(subjectRDNSequence, &subjectEmailAddressesToCheck) {
			errors.AddError(kNotPermittedByNameConstraints)
			return
		}
	}
	if subjectAltNames != nil {
		if n.ConstrainedNameTypes&subjectAltNames.PresentNameTypes&^supportedNameTypes != 0 {
			errors.AddError(kNotPermittedByNameConstraints)
			return
		}
		if n.ConstrainedNameTypes&GeneralNameRFC822Name != 0 {
			for _, s := range subjectAltNames.RFC822Names {
				if !n.IsPermittedRfc822Name(s, false) {
					errors.AddError(kNotPermittedByNameConstraints)
					return
				}
			}
		}
		for _, s := range subjectAltNames.DNSNames {
			if !n.IsPermittedDNSName(s) {
				errors.AddError(kNotPermittedByNameConstraints)
				return
			}
		}
		for _, s := range subjectAltNames.DirectoryNames {
			if !n.IsPermittedDirectoryName(s) {
				errors.AddError(kNotPermittedByNameConstraints)
				return
			}
		}
		for _, ip := range subjectAltNames.IPAddresses {
			if !n.IsPermittedIP(ip) {
				errors.AddError(kNotPermittedByNameConstraints)
				return
			}
		}
	}
	for _, s := range subjectEmailAddressesToCheck {
		if !n.IsPermittedRfc822Name(s, true) {
			errors.AddError(kNotPermittedByNameConstraints)
			return
		}
	}
	if subjectAltNames != nil && len(subjectRDNSequence) == 0 {
		return
	}
	if !n.IsPermittedDirectoryName(subjectRDNSequence) {
		errors.AddError(kNotPermittedByNameConstraints)
	}
}

func (n *NameConstraints) IsPermittedRfc822Name(name string, caseInsensitiveExcludeLocalPart bool) bool {
	parts := SplitString(name, '@')
	if len(parts) != 2 {
		return false
	}
	if !isAllowedRfc822LocalPart(parts[0]) || !isAllowedRfc822Domain(parts[1]) {
		return false
	}
	for _, ex := range n.ExcludedSubtrees.RFC822Names {
		if rfc822NameMatches(parts[0], parts[1], ex, rfc822Excluded, caseInsensitiveExcludeLocalPart) {
			return false
		}
	}
	if n.PermittedSubtrees.PresentNameTypes&GeneralNameRFC822Name == 0 {
		return true
	}
	for _, pm := range n.PermittedSubtrees.RFC822Names {
		if rfc822NameMatches(parts[0], parts[1], pm, rfc822Permitted, false) {
			return true
		}
	}
	return false
}

func (n *NameConstraints) IsPermittedDNSName(name string) bool {
	for _, ex := range n.ExcludedSubtrees.DNSNames {
		if dnsNameMatches(name, ex, wildcardPartialMatch) {
			return false
		}
	}
	if n.PermittedSubtrees.PresentNameTypes&GeneralNameDNSName == 0 {
		return true
	}
	for _, pm := range n.PermittedSubtrees.DNSNames {
		if dnsNameMatches(name, pm, wildcardFullMatch) {
			return true
		}
	}
	return false
}

func (n *NameConstraints) IsPermittedDirectoryName(name der.Input) bool {
	for _, ex := range n.ExcludedSubtrees.DirectoryNames {
		if VerifyNameInSubtree(name, ex) {
			return false
		}
	}
	if n.PermittedSubtrees.PresentNameTypes&GeneralNameDirectoryName == 0 {
		return true
	}
	for _, pm := range n.PermittedSubtrees.DirectoryNames {
		if VerifyNameInSubtree(name, pm) {
			return true
		}
	}
	return false
}

func (n *NameConstraints) IsPermittedIP(ip der.Input) bool {
	for _, ex := range n.ExcludedSubtrees.IPAddressRanges {
		if IPAddressMatchesWithNetmask(ip, ex.Address, ex.Mask) {
			return false
		}
	}
	if n.PermittedSubtrees.PresentNameTypes&GeneralNameIPAddress == 0 {
		return true
	}
	for _, pm := range n.PermittedSubtrees.IPAddressRanges {
		if IPAddressMatchesWithNetmask(ip, pm.Address, pm.Mask) {
			return true
		}
	}
	return false
}
