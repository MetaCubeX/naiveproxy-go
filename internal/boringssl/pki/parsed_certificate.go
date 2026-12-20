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
	p := der.NewParser(tlv)
	return p.ReadTag(bs.Sequence, value) && !p.HasMore()
}

func (c *ParsedCertificate) GetExtension(oid der.Input, out *ParsedExtension) bool {
	if c.TBS.ExtensionsTLV == nil {
		return false
	}
	ext, found := c.Extensions[string(oid)]
	*out = ext
	return found
}

// CreateParsedCertificateFromDER copies raw DER, including views into an OCSP response.
func CreateParsedCertificateFromDER(data []byte, options ParseCertificateOptions, errors *CertErrors) *ParsedCertificate {
	return CreateParsedCertificateFromBuffer(bytes.Clone(data), options, errors)
}

// CreateParsedCertificateFromBuffer retains a reference to a single immutable
// DER buffer, as ParsedCertificate::Create does with its CRYPTO_BUFFER. Callers
// must use CreateParsedCertificateFromDER for mutable or temporary input.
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
	var subject, issuer der.Input
	if !getSequenceValue(result.TBS.SubjectTLV, &subject) {
		errors.AddError(kFailedReadingIssuerOrSubject)
		return nil
	}
	if !NormalizeName(subject, &result.NormalizedSubject, errors) {
		errors.AddError(kFailedNormalizingSubject)
		return nil
	}
	if !getSequenceValue(result.TBS.IssuerTLV, &issuer) {
		errors.AddError(kFailedReadingIssuerOrSubject)
		return nil
	}
	if !NormalizeName(issuer, &result.NormalizedIssuer, errors) {
		errors.AddError(kFailedNormalizingIssuer)
		return nil
	}
	if result.TBS.ExtensionsTLV != nil {
		if !ParseExtensions(*result.TBS.ExtensionsTLV, &result.Extensions) {
			errors.AddError(kFailedParsingExtensions)
			return nil
		}
		var ext ParsedExtension
		if result.GetExtension(der.Input(kBasicConstraintsOid), &ext) {
			result.HasBasicConstraints = true
			if !ParseBasicConstraints(ext.Value, &result.BasicConstraints) {
				errors.AddError(kFailedParsingBasicConstraints)
				return nil
			}
		}
		if result.GetExtension(der.Input(kKeyUsageOid), &ext) {
			result.HasKeyUsage = true
			if !ParseKeyUsage(ext.Value, &result.KeyUsage) {
				errors.AddError(kFailedParsingKeyUsage)
				return nil
			}
		}
		if result.GetExtension(der.Input(kExtKeyUsageOid), &ext) {
			result.HasExtendedKeyUsage = true
			if !ParseEKUExtension(ext.Value, &result.ExtendedKeyUsage) {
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
			if len(subject) == 0 && !result.SubjectAltNamesExtension.Critical {
				errors.AddError(kSubjectAltNameNotCritical)
				return nil
			}
		}
		if result.GetExtension(der.Input(kNameConstraintsOid), &ext) {
			result.NameConstraints = CreateNameConstraints(ext.Value, ext.Critical, errors)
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
		if result.GetExtension(der.Input(kCertificatePoliciesOid), &ext) {
			result.HasPolicyOIDs = true
			if !ParseCertificatePoliciesExtensionOids(ext.Value, false, &result.PolicyOIDs, errors) {
				errors.AddError(kFailedParsingPolicies)
				return nil
			}
		}
		if result.GetExtension(der.Input(kPolicyConstraintsOid), &ext) {
			result.HasPolicyConstraints = true
			if !ParsePolicyConstraints(ext.Value, &result.PolicyConstraints) {
				errors.AddError(kFailedParsingPolicyConstraints)
				return nil
			}
		}
		if result.GetExtension(der.Input(kPolicyMappingsOid), &ext) {
			result.HasPolicyMappings = true
			if !ParsePolicyMappings(ext.Value, &result.PolicyMappings) {
				errors.AddError(kFailedParsingPolicyMappings)
				return nil
			}
		}
		if result.GetExtension(der.Input(kInhibitAnyPolicyOid), &ext) {
			result.InhibitAnyPolicy = ParseInhibitAnyPolicy(ext.Value)
			if result.InhibitAnyPolicy == nil {
				errors.AddError(kFailedParsingInhibitAnyPolicy)
				return nil
			}
		}
		if result.GetExtension(der.Input(kSubjectKeyIdentifierOid), &ext) {
			result.SubjectKeyIdentifier = new(der.Input)
			if !ParseSubjectKeyIdentifier(ext.Value, result.SubjectKeyIdentifier) {
				errors.AddError(kFailedParsingSubjectKeyIdentifier)
				return nil
			}
		}
		if result.GetExtension(der.Input(kAuthorityKeyIdentifierOid), &ext) {
			result.AuthorityKeyIdentifier = new(ParsedAuthorityKeyIdentifier)
			if !ParseAuthorityKeyIdentifier(ext.Value, result.AuthorityKeyIdentifier) {
				errors.AddError(kFailedParsingAuthorityKeyIdentifier)
				return nil
			}
		}
	}
	return result
}

func CreateAndAddToVector(data []byte, options ParseCertificateOptions, chain *ParsedCertificateList, errors *CertErrors) bool {
	cert := CreateParsedCertificateFromDER(data, options, errors)
	if cert == nil {
		return false
	}
	*chain = append(*chain, cert)
	return true
}
