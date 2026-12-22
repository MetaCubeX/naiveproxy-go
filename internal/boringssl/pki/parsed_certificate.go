// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/parsed_certificate.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

// ParsedCertificate owns the DER backing all of its input views. Treat the
// object and those views as immutable. Parsing does not establish trust.
type ParsedCertificate struct {
	Cert, TbsCertificateTLV, SignatureAlgorithmTLV der.Input
	SignatureValue                                 der.BitString
	TBS                                            ParsedTbsCertificate
	SignatureAlgorithm                             *SignatureAlgorithm
	NormalizedSubject, NormalizedIssuer            string
	HasBasicConstraints                            bool
	BasicConstraints                               ParsedBasicConstraints
	HasKeyUsage                                    bool
	KeyUsage                                       der.BitString
	HasExtendedKeyUsage                            bool
	ExtendedKeyUsage                               []der.Input
	SubjectAltNamesExtension                       ParsedExtension
	SubjectAltNames                                *GeneralNames
	NameConstraints                                *NameConstraints
	HasAuthorityInfoAccess                         bool
	AuthorityInfoAccessExtension                   ParsedExtension
	CAIssuersURIs, OCSPURIs                        []string
	HasPolicyOIDs                                  bool
	PolicyOIDs                                     []der.Input
	HasPolicyConstraints                           bool
	PolicyConstraints                              ParsedPolicyConstraints
	HasPolicyMappings                              bool
	PolicyMappings                                 []ParsedPolicyMapping
	InhibitAnyPolicy                               *uint8
	AuthorityKeyIdentifier                         *ParsedAuthorityKeyIdentifier
	SubjectKeyIdentifier                           *der.Input
	Extensions                                     Extensions
}

type ParsedCertificateList []*ParsedCertificate

func getSequenceValue(tlv der.Input, value *der.Input) bool {
	parser := der.NewParser(tlv)
	return parser.ReadTag(bs.Sequence, value) && !parser.HasMore()
}

func (c *ParsedCertificate) GetExtension(oid der.Input, out *ParsedExtension) bool {
	if c.TBS.ExtensionsTLV == nil {
		return false
	}
	ext, found := c.Extensions[string(oid)]
	*out = ext
	return found
}

// CreateParsedCertificateFromBuffer retains the immutable DER backing all
// parsed views. Callers with temporary or mutable data must clone it first,
// as CRYPTO_BUFFER_new does before ParsedCertificate::Create.
func CreateParsedCertificateFromBuffer(data []byte, options ParseCertificateOptions, errors *CertErrors) *ParsedCertificate {
	if errors == nil {
		errors = new(CertErrors)
	}
	result := &ParsedCertificate{Cert: data[:len(data):len(data)]}
	if !ParseCertificate(result.Cert, &result.TbsCertificateTLV, &result.SignatureAlgorithmTLV, &result.SignatureValue, errors) {
		errors.AddError(kFailedParsingCertificate)
		return nil
	}
	if !ParseTbsCertificate(result.TbsCertificateTLV, options, &result.TBS, errors) {
		errors.AddError(kFailedParsingTbsCertificate)
		return nil
	}
	if alg, ok := ParseSignatureAlgorithm(result.SignatureAlgorithmTLV); ok {
		result.SignatureAlgorithm = &alg
	}
	var subjectValue der.Input
	if !getSequenceValue(result.TBS.SubjectTLV, &subjectValue) {
		errors.AddError(kFailedReadingIssuerOrSubject)
		return nil
	}
	if !NormalizeName(subjectValue, &result.NormalizedSubject, errors) {
		errors.AddError(kFailedNormalizingSubject)
		return nil
	}
	var issuerValue der.Input
	if !getSequenceValue(result.TBS.IssuerTLV, &issuerValue) {
		errors.AddError(kFailedReadingIssuerOrSubject)
		return nil
	}
	if !NormalizeName(issuerValue, &result.NormalizedIssuer, errors) {
		errors.AddError(kFailedNormalizingIssuer)
		return nil
	}
	if result.TBS.ExtensionsTLV != nil {
		if !ParseExtensions(*result.TBS.ExtensionsTLV, &result.Extensions) {
			errors.AddError(kFailedParsingExtensions)
			return nil
		}
		var extension ParsedExtension
		if result.GetExtension(der.Input(kBasicConstraintsOid), &extension) {
			result.HasBasicConstraints = true
			if !ParseBasicConstraints(extension.Value, &result.BasicConstraints) {
				errors.AddError(kFailedParsingBasicConstraints)
				return nil
			}
		}
		if result.GetExtension(der.Input(kKeyUsageOid), &extension) {
			result.HasKeyUsage = true
			if !ParseKeyUsage(extension.Value, &result.KeyUsage) {
				errors.AddError(kFailedParsingKeyUsage)
				return nil
			}
		}
		if result.GetExtension(der.Input(kExtKeyUsageOid), &extension) {
			result.HasExtendedKeyUsage = true
			if !ParseEKUExtension(extension.Value, &result.ExtendedKeyUsage) {
				errors.AddError(kFailedParsingEku)
				return nil
			}
		}
		if result.GetExtension(der.Input(kSubjectAltNameOid), &result.SubjectAltNamesExtension) {
			result.SubjectAltNames = CreateGeneralNames(result.SubjectAltNamesExtension.Value, errors)
			if result.SubjectAltNames == nil {
				errors.AddError(kFailedParsingSubjectAltName)
				return nil
			}
			if len(subjectValue) == 0 && !result.SubjectAltNamesExtension.Critical {
				errors.AddError(kSubjectAltNameNotCritical)
				return nil
			}
		}
		if result.GetExtension(der.Input(kNameConstraintsOid), &extension) {
			result.NameConstraints = CreateNameConstraints(extension.Value, extension.Critical, errors)
			if result.NameConstraints == nil {
				errors.AddError(kFailedParsingNameConstraints)
				return nil
			}
		}
		if result.GetExtension(der.Input(kAuthorityInfoAccessOid), &result.AuthorityInfoAccessExtension) {
			result.HasAuthorityInfoAccess = true
			if !ParseAuthorityInfoAccessURIs(result.AuthorityInfoAccessExtension.Value, &result.CAIssuersURIs, &result.OCSPURIs) {
				errors.AddError(kFailedParsingAia)
				return nil
			}
		}
		if result.GetExtension(der.Input(kCertificatePoliciesOid), &extension) {
			result.HasPolicyOIDs = true
			if !ParseCertificatePoliciesExtensionOids(extension.Value, false, &result.PolicyOIDs, errors) {
				errors.AddError(kFailedParsingPolicies)
				return nil
			}
		}
		if result.GetExtension(der.Input(kPolicyConstraintsOid), &extension) {
			result.HasPolicyConstraints = true
			if !ParsePolicyConstraints(extension.Value, &result.PolicyConstraints) {
				errors.AddError(kFailedParsingPolicyConstraints)
				return nil
			}
		}
		if result.GetExtension(der.Input(kPolicyMappingsOid), &extension) {
			result.HasPolicyMappings = true
			if !ParsePolicyMappings(extension.Value, &result.PolicyMappings) {
				errors.AddError(kFailedParsingPolicyMappings)
				return nil
			}
		}
		if result.GetExtension(der.Input(kInhibitAnyPolicyOid), &extension) {
			result.InhibitAnyPolicy = ParseInhibitAnyPolicy(extension.Value)
			if result.InhibitAnyPolicy == nil {
				errors.AddError(kFailedParsingInhibitAnyPolicy)
				return nil
			}
		}
		if result.GetExtension(der.Input(kSubjectKeyIdentifierOid), &extension) {
			result.SubjectKeyIdentifier = new(der.Input)
			if !ParseSubjectKeyIdentifier(extension.Value, result.SubjectKeyIdentifier) {
				errors.AddError(kFailedParsingSubjectKeyIdentifier)
				return nil
			}
		}
		if result.GetExtension(der.Input(kAuthorityKeyIdentifierOid), &extension) {
			result.AuthorityKeyIdentifier = new(ParsedAuthorityKeyIdentifier)
			if !ParseAuthorityKeyIdentifier(extension.Value, result.AuthorityKeyIdentifier) {
				errors.AddError(kFailedParsingAuthorityKeyIdentifier)
				return nil
			}
		}
	}
	return result
}

func CreateAndAddToVector(data []byte, options ParseCertificateOptions, chain *ParsedCertificateList, errors *CertErrors) bool {
	cert := CreateParsedCertificateFromBuffer(bytes.Clone(data), options, errors)
	if cert == nil {
		return false
	}
	*chain = append(*chain, cert)
	return true
}
