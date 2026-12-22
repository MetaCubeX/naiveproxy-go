// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_name_match.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type charsetEnforcement int

const (
	noEnforcement charsetEnforcement = iota
	enforcePrintableString
	enforceASCII
)

func normalizeDirectoryString(enforcement charsetEnforcement, output *string) bool {
	buf := []byte(*output)
	readIter, writeIter := 0, 0
	for readIter < len(buf) && buf[readIter] == ' ' {
		readIter++
	}
	for ; readIter < len(buf); readIter++ {
		c := buf[readIter]
		if c == ' ' {
			nextIter := readIter + 1
			if nextIter < len(buf) && buf[nextIter] != ' ' {
				buf[writeIter] = ' '
				writeIter++
			}
		} else if c >= 'A' && c <= 'Z' {
			buf[writeIter] = c + ('a' - 'A')
			writeIter++
		} else {
			switch enforcement {
			case enforcePrintableString:
				if !((c >= 'a' && c <= 'z') || (c >= '\'' && c <= ':') || c == '=' || c == '?') {
					*output = string(buf)
					return false
				}
			case enforceASCII:
				if c > 0x7f {
					*output = string(buf)
					return false
				}
			}
			buf[writeIter] = c
			writeIter++
		}
	}
	*output = string(buf[:writeIter])
	return true
}

func normalizeValue(attr X509NameAttribute, out *string, errors *CertErrors) bool {
	if errors == nil {
		panic("normalizeValue: nil output")
	}
	if !attr.ValueAsStringUnsafe(out) {
		errors.AddError(kFailedConvertingAttributeValue, CreateCertErrorParams1SizeT("tag", uint64(attr.ValueTag)))
		return false
	}
	success := false
	switch attr.ValueTag {
	case bs.PrintableString:
		success = normalizeDirectoryString(enforcePrintableString, out)
	case bs.BMPString, bs.UniversalString, bs.UTF8String:
		success = normalizeDirectoryString(noEnforcement, out)
	case bs.IA5String:
		success = normalizeDirectoryString(enforceASCII, out)
	}
	if !success {
		errors.AddError(kFailedNormalizingString, CreateCertErrorParams1SizeT("tag", uint64(attr.ValueTag)))
	}
	return success
}

func isNormalizableDirectoryString(tag bs.Tag) bool {
	switch tag {
	case bs.PrintableString, bs.UTF8String, bs.IA5String, bs.UniversalString, bs.BMPString:
		return true
	}
	return false
}

func verifyValueMatch(a, b X509NameAttribute) bool {
	if isNormalizableDirectoryString(a.ValueTag) && isNormalizableDirectoryString(b.ValueTag) {
		var aNormalized, bNormalized string
		var unusedErrors CertErrors
		if !normalizeValue(a, &aNormalized, &unusedErrors) || !normalizeValue(b, &bNormalized, &unusedErrors) {
			return false
		}
		return aNormalized == bNormalized
	}
	if a.ValueTag != b.ValueTag {
		return false
	}
	return a.Value.Equal(b.Value)
}

func verifyRdnMatch(aParser, bParser *der.Parser) bool {
	var aTypeAndValues, bTypeAndValues RelativeDistinguishedName
	if !ReadRdn(aParser, &aTypeAndValues) || !ReadRdn(bParser, &bTypeAndValues) {
		return false
	}
	if len(aTypeAndValues) != len(bTypeAndValues) {
		return false
	}

	for _, a := range aTypeAndValues {
		bIter := 0
		for ; bIter < len(bTypeAndValues); bIter++ {
			b := bTypeAndValues[bIter]
			if a.Type.Equal(b.Type) && verifyValueMatch(a, b) {
				break
			}
		}
		if bIter == len(bTypeAndValues) {
			return false
		}
		// Each attribute can pair with exactly one member of the other SET.
		bTypeAndValues = append(bTypeAndValues[:bIter], bTypeAndValues[bIter+1:]...)
	}
	return true
}

type nameMatchType int

const (
	exactMatch nameMatchType = iota
	subtreeMatch
)

func verifyNameMatchInternal(a, b der.Input, matchType nameMatchType) bool {
	aRDNSequenceCounter := der.NewParser(a)
	bRDNSequenceCounter := der.NewParser(b)
	for aRDNSequenceCounter.HasMore() && bRDNSequenceCounter.HasMore() {
		if !aRDNSequenceCounter.SkipTag(bs.Set) || !bRDNSequenceCounter.SkipTag(bs.Set) {
			return false
		}
	}
	if bRDNSequenceCounter.HasMore() {
		return false
	}
	if matchType == exactMatch && aRDNSequenceCounter.HasMore() {
		return false
	}

	aRDNSequence := der.NewParser(a)
	bRDNSequence := der.NewParser(b)
	for aRDNSequence.HasMore() && bRDNSequence.HasMore() {
		var aRDN, bRDN der.Parser
		if !aRDNSequence.ReadConstructed(bs.Set, &aRDN) ||
			!bRDNSequence.ReadConstructed(bs.Set, &bRDN) {
			return false
		}
		if !verifyRdnMatch(&aRDN, &bRDN) {
			return false
		}
	}
	return true
}

func NormalizeName(name der.Input, normalized *string, errors *CertErrors) bool {
	if errors == nil {
		panic("NormalizeName: nil output")
	}
	rdnSequenceParser := der.NewParser(name)
	var cbb bs.CBB
	defer cbb.Cleanup()
	if !cbb.Init(0) {
		return false
	}
	for rdnSequenceParser.HasMore() {
		var rdnParser der.Parser
		if !rdnSequenceParser.ReadConstructed(bs.Set, &rdnParser) {
			return false
		}
		var typeAndValues RelativeDistinguishedName
		if !ReadRdn(&rdnParser, &typeAndValues) {
			return false
		}
		var rdnCBB bs.CBB
		if !cbb.AddASN1(&rdnCBB, bs.Set) {
			return false
		}
		for _, typeAndValue := range typeAndValues {
			var attributeTypeAndValueCBB, typeCBB, valueCBB bs.CBB
			if !rdnCBB.AddASN1(&attributeTypeAndValueCBB, bs.Sequence) {
				return false
			}
			if !attributeTypeAndValueCBB.AddASN1(&typeCBB, bs.Object) || !typeCBB.AddBytes(typeAndValue.Type) {
				return false
			}
			if isNormalizableDirectoryString(typeAndValue.ValueTag) {
				var normalizedValue string
				if !normalizeValue(typeAndValue, &normalizedValue, errors) {
					return false
				}
				if !attributeTypeAndValueCBB.AddASN1(&valueCBB, bs.UTF8String) || !valueCBB.AddBytes([]byte(normalizedValue)) {
					return false
				}
			} else {
				if !attributeTypeAndValueCBB.AddASN1(&valueCBB, typeAndValue.ValueTag) || !valueCBB.AddBytes(typeAndValue.Value) {
					return false
				}
			}
			if !rdnCBB.Flush() {
				return false
			}
		}
		if !rdnCBB.FlushASN1SetOf() || !cbb.Flush() {
			return false
		}
	}
	*normalized = string(cbb.Data())
	return true
}

func VerifyNameMatch(a, b der.Input) bool { return verifyNameMatchInternal(a, b, exactMatch) }

func VerifyNameInSubtree(name, parent der.Input) bool {
	return verifyNameMatchInternal(name, parent, subtreeMatch)
}

func FindEmailAddressesInName(nameRDNSequence der.Input, containedEmailAddresses *[]string) bool {
	*containedEmailAddresses = (*containedEmailAddresses)[:0]
	rdnSequenceParser := der.NewParser(nameRDNSequence)
	for rdnSequenceParser.HasMore() {
		var rdnParser der.Parser
		if !rdnSequenceParser.ReadConstructed(bs.Set, &rdnParser) {
			return false
		}
		var typeAndValues RelativeDistinguishedName
		if !ReadRdn(&rdnParser, &typeAndValues) {
			return false
		}
		for _, typeAndValue := range typeAndValues {
			if string(typeAndValue.Type) == kTypeEmailAddressOid {
				var emailAddress string
				if !typeAndValue.ValueAsString(&emailAddress) {
					return false
				}
				*containedEmailAddresses = append(*containedEmailAddresses, emailAddress)
			}
		}
	}
	return true
}
