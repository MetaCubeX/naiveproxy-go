// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/path_builder.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"crypto/sha256"
	"sort"
	"strings"
	"unsafe"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

func fingerPrintParsedCertificate(c *ParsedCertificate) string {
	hash := sha256.Sum256(c.Cert)
	return HexEncode(hash[:])
}

func certDebugString(c *ParsedCertificate) string {
	var subject RDNSequence
	var name string
	if !ParseName(c.TBS.SubjectTLV, &subject) || !ConvertToRFC2253(subject, &name) {
		name = "???"
	}
	return fingerPrintParsedCertificate(c) + " " + name
}

func pathDebugString(certs ParsedCertificateList) string {
	var s strings.Builder
	for _, cert := range certs {
		if s.Len() != 0 {
			s.WriteByte('\n')
		}
		s.WriteByte(' ')
		s.WriteString(certDebugString(cert))
	}
	return s.String()
}

type issuerEntry struct {
	cert                       *ParsedCertificate
	trust                      TrustAnchor
	trustAndKeyIDMatchOrdering int
}

type keyIdentifierMatch int

const (
	keyMatch keyIdentifierMatch = iota
	keyNoData
	keyMismatch
)

func calculateKeyIdentifierMatch(target, issuer *ParsedCertificate) keyIdentifierMatch {
	aki := target.AuthorityKeyIdentifier
	if aki == nil {
		return keyNoData
	}
	if aki.KeyIdentifier != nil && issuer.SubjectKeyIdentifier != nil {
		if !aki.KeyIdentifier.Equal(*issuer.SubjectKeyIdentifier) {
			return keyMismatch
		}
		return keyMatch
	}
	return keyNoData
}

const (
	trustedAndKeyIDMatch = iota
	trustedAndKeyIDNoData
	keyIDMatchOrder
	keyIDNoData
	trustedAndKeyIDMismatch
	keyIDMismatch
	distrustedAndKeyIDMatch
	distrustedAndKeyIDNoData
	distrustedAndKeyIDMismatch
)

func trustAndKeyIdentifierMatchToOrder(target, issuer *ParsedCertificate, issuerTrust CertificateTrust) int {
	keyIDMatch := calculateKeyIdentifierMatch(target, issuer)
	switch issuerTrust.Type {
	case TrustedAnchor, TrustedAnchorOrLeaf:
		switch keyIDMatch {
		case keyMatch:
			return trustedAndKeyIDMatch
		case keyNoData:
			return trustedAndKeyIDNoData
		case keyMismatch:
			return trustedAndKeyIDMismatch
		}
	case Unspecified, TrustedLeaf:
		switch keyIDMatch {
		case keyMatch:
			return keyIDMatchOrder
		case keyNoData:
			return keyIDNoData
		case keyMismatch:
			return keyIDMismatch
		}
	case Distrusted:
		switch keyIDMatch {
		case keyMatch:
			return distrustedAndKeyIDMatch
		case keyNoData:
			return distrustedAndKeyIDNoData
		case keyMismatch:
			return distrustedAndKeyIDMismatch
		}
	}
	panic("invalid issuer trust or key identifier match")
}

// BytesAsStringView in include/openssl/span.h. Use only the immutable
// DER owned by ParsedCertificate. The issuer and path sets retain these
// views until their respective certificates leave the search.
func bytesAsStringView(in der.Input) string {
	return unsafe.String(unsafe.SliceData(in), len(in))
}

type certIssuersIter struct {
	cert                                 *ParsedCertificate
	sources                              *[]CertIssuerSource
	store                                TrustStore
	issuers                              []issuerEntry
	curIssuer, skippedIssuerCount        int
	issuersNeedSort                      bool
	presentIssuers                       map[string]struct{}
	didInitialQuery, didAsyncIssuerQuery bool
	curAsyncRequest                      int
	pendingAsyncRequests                 []IssuerRequest
}

func newCertIssuersIter(cert *ParsedCertificate, sources *[]CertIssuerSource, store TrustStore) *certIssuersIter {
	return &certIssuersIter{
		cert:           cert,
		sources:        sources,
		store:          store,
		presentIssuers: make(map[string]struct{}),
	}
}

func (it *certIssuersIter) hadNonSkippedIssuers() bool {
	return len(it.issuers) > it.skippedIssuerCount
}

func (it *certIssuersIter) hasCurrentIssuer() bool { return it.curIssuer < len(it.issuers) }

func (it *certIssuersIter) getNextIssuer() issuerEntry {
	if !it.didInitialQuery {
		it.didInitialQuery = true
		for _, source := range *it.sources {
			var issuers ParsedCertificateList
			source.SyncGetIssuersOf(it.cert, &issuers)
			it.addIssuers(issuers)
		}
		it.maybeAddMTCIssuer()
	}
	if !it.hasCurrentIssuer() {
		if !it.didAsyncIssuerQuery {
			it.doAsyncIssuerQuery()
		}
		for !it.hasCurrentIssuer() && it.curAsyncRequest < len(it.pendingAsyncRequests) {
			var issuers ParsedCertificateList
			it.pendingAsyncRequests[it.curAsyncRequest].GetNext(&issuers)
			if len(issuers) == 0 {
				it.pendingAsyncRequests[it.curAsyncRequest] = nil
				it.curAsyncRequest++
			} else {
				it.addIssuers(issuers)
			}
		}
	}
	if it.hasCurrentIssuer() {
		it.sortRemainingIssuers()
		entry := it.issuers[it.curIssuer]
		it.curIssuer++
		return entry
	}
	return issuerEntry{}
}

func (it *certIssuersIter) addIssuers(newIssuers ParsedCertificateList) {
	for _, issuer := range newIssuers {
		derCert := bytesAsStringView(issuer.Cert)
		if _, present := it.presentIssuers[derCert]; present {
			continue
		}
		it.presentIssuers[derCert] = struct{}{}
		var entry issuerEntry
		entry.cert = issuer
		entry.trust = TrustAnchor{Trust: it.store.GetTrust(entry.cert)}
		entry.trustAndKeyIDMatchOrdering = trustAndKeyIdentifierMatchToOrder(it.cert, entry.cert, entry.trust.Trust)
		it.issuers = append(it.issuers, entry)
		it.issuersNeedSort = true
	}
}

func (it *certIssuersIter) maybeAddMTCIssuer() {
	mtcTrustAnchor := it.store.GetTrustedMTCIssuerOf(it.cert)
	if mtcTrustAnchor == nil {
		return
	}
	trustAnchorCert := mtcTrustAnchor.AsCert()
	it.presentIssuers[bytesAsStringView(trustAnchorCert.Cert)] = struct{}{}
	var entry issuerEntry
	entry.cert = trustAnchorCert
	entry.trust = TrustAnchor{mtcTrustAnchor.CertTrust(), mtcTrustAnchor}
	entry.trustAndKeyIDMatchOrdering = trustedAndKeyIDMatch
	it.issuers = append(it.issuers, entry)
	it.issuersNeedSort = true
}

func (it *certIssuersIter) doAsyncIssuerQuery() {
	if it.didAsyncIssuerQuery {
		panic("duplicate asynchronous issuer query")
	}
	it.didAsyncIssuerQuery = true
	it.curAsyncRequest = 0
	for _, certIssuerSource := range *it.sources {
		var request IssuerRequest
		certIssuerSource.AsyncGetIssuersOf(it.cert, &request)
		if request != nil {
			it.pendingAsyncRequests = append(it.pendingAsyncRequests, request)
		}
	}
}

func (it *certIssuersIter) sortRemainingIssuers() {
	if !it.issuersNeedSort {
		return
	}
	remaining := it.issuers[it.curIssuer:]
	sort.SliceStable(remaining, func(i, j int) bool {
		issuer1, issuer2 := &remaining[i], &remaining[j]
		// Reversing the remaining std::tie terms gives preference to
		// self-issued certificates and later notBefore and notAfter dates.
		if issuer1.trustAndKeyIDMatchOrdering != issuer2.trustAndKeyIDMatchOrdering {
			return issuer1.trustAndKeyIDMatchOrdering < issuer2.trustAndKeyIDMatchOrdering
		}
		issuer1SelfIssued := isSelfIssued(issuer1.cert)
		issuer2SelfIssued := isSelfIssued(issuer2.cert)
		if issuer1SelfIssued != issuer2SelfIssued {
			return issuer1SelfIssued
		}
		if issuer1.cert.TBS.ValidityNotBefore != issuer2.cert.TBS.ValidityNotBefore {
			return issuer2.cert.TBS.ValidityNotBefore.Less(issuer1.cert.TBS.ValidityNotBefore)
		}
		return issuer2.cert.TBS.ValidityNotAfter.Less(issuer1.cert.TBS.ValidityNotAfter)
	})
	it.issuersNeedSort = false
}

type certPathKey struct {
	subject, san, spki string
}

func getKey(cert *ParsedCertificate) certPathKey {
	return certPathKey{
		cert.NormalizedSubject,
		bytesAsStringView(cert.SubjectAltNamesExtension.Value),
		bytesAsStringView(cert.TBS.SPKITLV),
	}
}

type certIssuerIterPath struct {
	curPath      []*certIssuersIter
	presentCerts map[certPathKey]struct{}
}

func (p *certIssuerIterPath) isPresent(cert *ParsedCertificate) bool {
	_, present := p.presentCerts[getKey(cert)]
	return present
}

func (p *certIssuerIterPath) append(certIssuersIter *certIssuersIter) {
	key := getKey(certIssuersIter.cert)
	if _, exists := p.presentCerts[key]; exists {
		panic("duplicate certificate on issuer path")
	}
	p.presentCerts[key] = struct{}{}
	p.curPath = append(p.curPath, certIssuersIter)
}

func (p *certIssuerIterPath) pop() {
	key := getKey(p.back().cert)
	if _, present := p.presentCerts[key]; !present {
		panic("missing certificate on issuer path")
	}
	delete(p.presentCerts, key)
	last := len(p.curPath) - 1
	p.curPath[last] = nil
	p.curPath = p.curPath[:last]
}

func (p *certIssuerIterPath) copyPath() ParsedCertificateList {
	out := make(ParsedCertificateList, 0, len(p.curPath))
	for _, n := range p.curPath {
		out = append(out, n.cert)
	}
	return out
}

func (p *certIssuerIterPath) back() *certIssuersIter { return p.curPath[len(p.curPath)-1] }

func (p *certIssuerIterPath) empty() bool { return len(p.curPath) == 0 }

func (p *certIssuerIterPath) length() int { return len(p.curPath) }

func (p *certIssuerIterPath) pathDebugString() string {
	var s strings.Builder
	for _, node := range p.curPath {
		if s.Len() != 0 {
			s.WriteByte('\n')
		}
		s.WriteByte(' ')
		s.WriteString(certDebugString(node.cert))
	}
	return s.String()
}

type certPathIter struct {
	nextIssuer issuerEntry
	curPath    certIssuerIterPath
	sources    []CertIssuerSource
	store      TrustStore
}

func newCertPathIter(cert *ParsedCertificate, store TrustStore) *certPathIter {
	it := &certPathIter{store: store}
	it.curPath.presentCerts = make(map[certPathKey]struct{})
	it.nextIssuer.cert = cert
	it.nextIssuer.trust = TrustAnchor{Trust: store.GetTrust(it.nextIssuer.cert)}
	return it
}

func (it *certPathIter) addCertIssuerSource(source CertIssuerSource) {
	it.sources = append(it.sources, source)
}

func (it *certPathIter) getNextPath(certs *ParsedCertificateList, anchor *TrustAnchor, errors *CertPathErrors, delegate CertPathBuilderDelegate, iterations *uint32, maxIterations, maxDepth uint32) bool {
	*certs = nil
	*anchor = TrustAnchor{Trust: ForUnspecified()}
	path := &it.curPath
	next := &it.nextIssuer
	for {
		if delegate.IsDeadlineExpired() {
			if path.empty() {
				if next.cert != nil {
					*certs = append(*certs, next.cert)
				}
			} else {
				*certs = path.copyPath()
			}
			errors.GetOtherErrors().AddError(kDeadlineExceeded)
			return false
		}
		if maxDepth > 0 && uint32(path.length()) >= maxDepth {
			*certs = path.copyPath()
			errors.GetOtherErrors().AddError(kDepthLimitExceeded)
			if delegate.IsDebugLogEnabled() {
				delegate.DebugLog("CertPathIter reached depth limit. Returning partial path and backtracking:\n" + pathDebugString(*certs))
			}
			path.pop()
			return true
		}
		if next.cert == nil {
			if path.empty() {
				if delegate.IsDebugLogEnabled() {
					delegate.DebugLog("CertPathIter exhausted all paths...")
				}
				return false
			}
			(*iterations)++
			if maxIterations > 0 && *iterations > maxIterations {
				*certs = path.copyPath()
				errors.GetOtherErrors().AddError(kIterationLimitExceeded)
				return false
			}
			*next = path.back().getNextIssuer()
			if next.cert == nil {
				if !path.back().hadNonSkippedIssuers() {
					*certs = path.copyPath()
					errors.GetErrorsForCert(len(*certs) - 1).AddError(kNoIssuersFound)
					if delegate.IsDebugLogEnabled() {
						delegate.DebugLog("CertPathIter returning partial path and backtracking:\n" + pathDebugString(*certs))
					}
					path.pop()
					return true
				}
				if delegate.IsDebugLogEnabled() {
					delegate.DebugLog("CertPathIter backtracking...")
				}
				path.pop()
				continue
			}
		}
		switch next.trust.Trust.Type {
		case TrustedAnchor:
			if path.empty() {
				if delegate.IsDebugLogEnabled() {
					delegate.DebugLog("Leaf is a trust anchor, considering as UNSPECIFIED")
				}
				next.trust.OverrideCertTrust(ForUnspecified())
			}
		case TrustedLeaf:
			if !path.empty() {
				if delegate.IsDebugLogEnabled() {
					delegate.DebugLog("Issuer is a trust leaf, considering as UNSPECIFIED")
				}
				next.trust.OverrideCertTrust(ForUnspecified())
			}
		}
		switch next.trust.Trust.Type {
		case TrustedLeaf, TrustedAnchorOrLeaf:
			if path.empty() && next.trust.Trust.RequireLeafSelfSigned &&
				!VerifyCertificateIsSelfSigned(next.cert, delegate.GetVerifyCache(), nil) {
				if delegate.IsDebugLogEnabled() {
					delegate.DebugLog("Leaf is trusted with require_leaf_selfsigned but is not self-signed, considering as UNSPECIFIED")
				}
				next.trust.OverrideCertTrust(ForUnspecified())
			}
		case TrustedAnchor, Distrusted, Unspecified:
		}

		switch next.trust.Trust.Type {
		case Distrusted, TrustedAnchor, TrustedAnchorOrLeaf, TrustedLeaf:
			*certs = path.copyPath()
			*certs = append(*certs, next.cert)
			if delegate.IsDebugLogEnabled() {
				delegate.DebugLog("CertPathIter returning path:\n" + pathDebugString(*certs))
			}
			*anchor = next.trust
			*next = issuerEntry{}
			return true
		case Unspecified:
			if path.isPresent(next.cert) {
				path.back().skippedIssuerCount++
				if delegate.IsDebugLogEnabled() {
					delegate.DebugLog("CertPathIter skipping dupe cert: " + certDebugString(next.cert))
				}
				*next = issuerEntry{}
				continue
			}
			path.append(newCertIssuersIter(next.cert, &it.sources, it.store))
			*next = issuerEntry{}
			if delegate.IsDebugLogEnabled() {
				delegate.DebugLog("CertPathIter cur_path_ =\n" + path.pathDebugString())
			}
		default:
			panic("invalid certificate trust")
		}
	}
}
