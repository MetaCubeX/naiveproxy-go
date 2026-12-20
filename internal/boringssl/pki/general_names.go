// Copyright 2017 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/general_names.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

type GeneralNameTypes int

const (
	GeneralNameNone      GeneralNameTypes = 0
	GeneralNameOtherName GeneralNameTypes = 1 << (iota - 1)
	GeneralNameRFC822Name
	GeneralNameDNSName
	GeneralNameX400Address
	GeneralNameDirectoryName
	GeneralNameEDIPartyName
	GeneralNameUniformResourceIdentifier
	GeneralNameIPAddress
	GeneralNameRegisteredID
	GeneralNameAllTypes GeneralNameTypes = (1 << 9) - 1
)

type ParseGeneralNameIPAddressType int

const (
	IPAddressOnly ParseGeneralNameIPAddressType = iota
	IPAddressAndNetmask
)

type IPAddressRange struct{ Address, Mask der.Input }
type GeneralNames struct {
	OtherNames                                   []der.Input
	RFC822Names, DNSNames                        []string
	X400Addresses, DirectoryNames, EDIPartyNames []der.Input
	UniformResourceIdentifiers                   []string
	IPAddresses                                  []der.Input
	IPAddressRanges                              []IPAddressRange
	RegisteredIDs                                []der.Input
	PresentNameTypes                             GeneralNameTypes
}

func CreateGeneralNames(generalNamesTLV der.Input, errors *CertErrors) *GeneralNames {
	if errors == nil {
		panic("CreateGeneralNames: nil output")
	}
	parser := der.NewParser(generalNamesTLV)
	var sequenceValue der.Input
	if !parser.ReadTag(bs.Sequence, &sequenceValue) {
		errors.AddError(kFailedReadingGeneralNames)
		return nil
	}
	if parser.HasMore() {
		errors.AddError(kGeneralNamesTrailingData)
		return nil
	}
	return CreateGeneralNamesFromValue(sequenceValue, errors)
}

func CreateGeneralNamesFromValue(generalNamesValue der.Input, errors *CertErrors) *GeneralNames {
	if errors == nil {
		panic("CreateGeneralNamesFromValue: nil output")
	}
	generalNames := new(GeneralNames)
	sequenceParser := der.NewParser(generalNamesValue)
	if !sequenceParser.HasMore() {
		errors.AddError(kGeneralNamesEmpty)
		return nil
	}
	for sequenceParser.HasMore() {
		var rawGeneralName der.Input
		if !sequenceParser.ReadRawTLV(&rawGeneralName) {
			errors.AddError(kFailedReadingGeneralName)
			return nil
		}
		if !ParseGeneralName(rawGeneralName, IPAddressOnly, generalNames, errors) {
			errors.AddError(kFailedParsingGeneralName)
			return nil
		}
	}
	return generalNames
}

func ParseGeneralName(input der.Input, ipAddressType ParseGeneralNameIPAddressType, subtrees *GeneralNames, errors *CertErrors) bool {
	parser := der.NewParser(input)
	var tag bs.Tag
	var value der.Input
	if !parser.ReadTagAndValue(&tag, &value) {
		return false
	}
	var nameType GeneralNameTypes = GeneralNameNone
	if tag == (bs.ContextSpecific | bs.Constructed | 0) {
		nameType = GeneralNameOtherName
		subtrees.OtherNames = append(subtrees.OtherNames, value)
	} else if tag == (bs.ContextSpecific | 1) {
		nameType = GeneralNameRFC822Name
		s := string(value)
		if !IsASCII(s) {
			errors.AddError(kRFC822NameNotAscii)
			return false
		}
		subtrees.RFC822Names = append(subtrees.RFC822Names, s)
	} else if tag == (bs.ContextSpecific | 2) {
		nameType = GeneralNameDNSName
		s := string(value)
		if !IsASCII(s) {
			errors.AddError(kDnsNameNotAscii)
			return false
		}
		subtrees.DNSNames = append(subtrees.DNSNames, s)
	} else if tag == (bs.ContextSpecific | bs.Constructed | 3) {
		nameType = GeneralNameX400Address
		subtrees.X400Addresses = append(subtrees.X400Addresses, value)
	} else if tag == (bs.ContextSpecific | bs.Constructed | 4) {
		nameType = GeneralNameDirectoryName
		nameParser := der.NewParser(value)
		var nameValue der.Input
		if !nameParser.ReadTag(bs.Sequence, &nameValue) || nameParser.HasMore() {
			return false
		}
		subtrees.DirectoryNames = append(subtrees.DirectoryNames, nameValue)
	} else if tag == (bs.ContextSpecific | bs.Constructed | 5) {
		nameType = GeneralNameEDIPartyName
		subtrees.EDIPartyNames = append(subtrees.EDIPartyNames, value)
	} else if tag == (bs.ContextSpecific | 6) {
		nameType = GeneralNameUniformResourceIdentifier
		s := string(value)
		if !IsASCII(s) {
			errors.AddError(kURINotAscii)
			return false
		}
		subtrees.UniformResourceIdentifiers = append(subtrees.UniformResourceIdentifiers, s)
	} else if tag == (bs.ContextSpecific | 7) {
		nameType = GeneralNameIPAddress
		if ipAddressType == IPAddressOnly {
			if len(value) != IPv4AddressSize && len(value) != IPv6AddressSize {
				errors.AddError(kFailedParsingIp)
				return false
			}
			subtrees.IPAddresses = append(subtrees.IPAddresses, value)
		} else {
			if ipAddressType != IPAddressAndNetmask {
				panic("invalid IP address type")
			}
			if len(value) != IPv4AddressSize*2 && len(value) != IPv6AddressSize*2 {
				errors.AddError(kFailedParsingIp)
				return false
			}
			addr := value.First(len(value) / 2)
			mask := value[len(value)/2:]
			if !IsValidNetmask(mask) {
				errors.AddError(kFailedParsingIp)
				return false
			}
			subtrees.IPAddressRanges = append(subtrees.IPAddressRanges, IPAddressRange{addr, mask})
		}
	} else if tag == (bs.ContextSpecific | 8) {
		nameType = GeneralNameRegisteredID
		subtrees.RegisteredIDs = append(subtrees.RegisteredIDs, value)
	} else {
		errors.AddError(kUnknownGeneralNameType, CreateCertErrorParams1SizeT("tag", uint64(tag)))
		return false
	}
	subtrees.PresentNameTypes |= nameType
	return true
}
