// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/parse_name.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"strings"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func OIDToString(oid der.Input) string {
	var c bs.CBS
	c.Init(oid)
	text, ok := c.ASN1OIDToText()
	if !ok {
		return ""
	}
	return text
}

// The same parse_name.h identifiers are used by Chromium's CertPrincipal.
const (
	TypeCommonNameOID           = kTypeCommonNameOid
	TypeLocalityNameOID         = kTypeLocalityNameOid
	TypeStateOrProvinceNameOID  = kTypeStateOrProvinceNameOid
	TypeCountryNameOID          = kTypeCountryNameOid
	TypeOrganizationNameOID     = kTypeOrganizationNameOid
	TypeOrganizationUnitNameOID = kTypeOrganizationUnitNameOid
)

type PrintableStringHandling int

const (
	DefaultPrintableString PrintableStringHandling = iota
	AsUTF8Hack
)

type X509NameAttribute struct {
	Type     der.Input
	ValueTag bs.Tag
	Value    der.Input
}

type RelativeDistinguishedName []X509NameAttribute
type RDNSequence []RelativeDistinguishedName

func (a X509NameAttribute) ValueAsString(out *string) bool {
	switch a.ValueTag {
	case bs.T61String:
		return der.ParseTeletexStringAsLatin1(a.Value, out)
	case bs.IA5String:
		return der.ParseIA5String(a.Value, out)
	case bs.PrintableString:
		return der.ParsePrintableString(a.Value, out)
	case bs.UTF8String:
		*out = string(a.Value)
		return true
	case bs.UniversalString:
		return der.ParseUniversalString(a.Value, out)
	case bs.BMPString:
		return der.ParseBmpString(a.Value, out)
	default:
		return false
	}
}

func (a X509NameAttribute) ValueAsStringWithUnsafeOptions(handling PrintableStringHandling, out *string) bool {
	if handling == AsUTF8Hack && a.ValueTag == bs.PrintableString {
		*out = string(a.Value)
		return true
	}
	return a.ValueAsString(out)
}

func (a X509NameAttribute) ValueAsStringUnsafe(out *string) bool {
	switch a.ValueTag {
	case bs.IA5String, bs.PrintableString, bs.T61String, bs.UTF8String:
		*out = string(a.Value)
		return true
	case bs.UniversalString:
		return der.ParseUniversalString(a.Value, out)
	case bs.BMPString:
		return der.ParseBmpString(a.Value, out)
	default:
		return false
	}
}

func (a X509NameAttribute) AsRFC2253String(out *string) bool {
	var typeString, valueString string
	if string(a.Type) == kTypeCommonNameOid {
		typeString = "CN"
	} else if string(a.Type) == kTypeSurnameOid {
		typeString = "SN"
	} else if string(a.Type) == kTypeCountryNameOid {
		typeString = "C"
	} else if string(a.Type) == kTypeLocalityNameOid {
		typeString = "L"
	} else if string(a.Type) == kTypeStateOrProvinceNameOid {
		typeString = "ST"
	} else if string(a.Type) == kTypeOrganizationNameOid {
		typeString = "O"
	} else if string(a.Type) == kTypeOrganizationUnitNameOid {
		typeString = "OU"
	} else if string(a.Type) == kTypeGivenNameOid {
		typeString = "givenName"
	} else if string(a.Type) == kTypeEmailAddressOid {
		typeString = "emailAddress"
	} else {
		typeString = OIDToString(a.Type)
		if typeString == "" {
			return false
		}
		valueString = "#" + HexEncode(a.Value)
	}
	if valueString == "" {
		var unescaped string
		if !a.ValueAsStringUnsafe(&unescaped) {
			return false
		}
		var text strings.Builder
		nonprintable := false
		for i := 0; i < len(unescaped); i++ {
			c := unescaped[i]
			if i == 0 && c == '#' {
				text.WriteString("\\#")
			} else if i == 0 && c == ' ' {
				text.WriteString("\\ ")
			} else if i == len(unescaped)-1 && c == ' ' {
				text.WriteString("\\ ")
			} else if c == ',' || c == '+' || c == '"' || c == '\\' || c == '<' || c == '>' || c == ';' {
				text.WriteByte('\\')
				text.WriteByte(c)
			} else if c < 32 || c > 126 {
				nonprintable = true
				text.WriteByte('\\')
				text.WriteString(HexEncode([]byte{c}))
			} else {
				text.WriteByte(c)
			}
		}
		valueString = text.String()
		if nonprintable && a.ValueTag == bs.T61String {
			valueString = "#" + HexEncode(a.Value)
		}
	}
	*out = typeString + "=" + valueString
	return true
}

func ReadRdn(parser *der.Parser, out *RelativeDistinguishedName) bool {
	for parser.HasMore() {
		var attrTypeAndValue der.Parser
		if !parser.ReadSequence(&attrTypeAndValue) {
			return false
		}
		var typ der.Input
		if !attrTypeAndValue.ReadTag(bs.Object, &typ) {
			return false
		}
		var tag bs.Tag
		var value der.Input
		if !attrTypeAndValue.ReadTagAndValue(&tag, &value) {
			return false
		}
		if attrTypeAndValue.HasMore() {
			return false
		}
		*out = append(*out, X509NameAttribute{typ, tag, value})
	}
	return len(*out) != 0
}

func ParseName(nameTLV der.Input, out *RDNSequence) bool {
	nameParser := der.NewParser(nameTLV)
	var nameValue der.Input
	if !nameParser.ReadTag(bs.Sequence, &nameValue) {
		return false
	}
	return ParseNameValue(nameValue, out)
}

func ParseNameValue(nameValue der.Input, out *RDNSequence) bool {
	rdnSequenceParser := der.NewParser(nameValue)
	for rdnSequenceParser.HasMore() {
		var rdnParser der.Parser
		if !rdnSequenceParser.ReadConstructed(bs.Set, &rdnParser) {
			return false
		}
		var typeAndValues RelativeDistinguishedName
		if !ReadRdn(&rdnParser, &typeAndValues) {
			return false
		}
		*out = append(*out, typeAndValues)
	}
	return true
}

func ConvertToRFC2253(rdnSequence RDNSequence, out *string) bool {
	var rdnsString strings.Builder
	size := len(rdnSequence)
	for i := 0; i < size; i++ {
		rdn := rdnSequence[size-i-1]
		var rdnString strings.Builder
		for _, atv := range rdn {
			if rdnString.Len() != 0 {
				rdnString.WriteByte('+')
			}
			var atvString string
			if !atv.AsRFC2253String(&atvString) {
				return false
			}
			rdnString.WriteString(atvString)
		}
		if rdnsString.Len() != 0 {
			rdnsString.WriteByte(',')
		}
		rdnsString.WriteString(rdnString.String())
	}
	*out = rdnsString.String()
	return true
}
