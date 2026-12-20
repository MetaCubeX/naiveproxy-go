// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/verify_certificate_chain.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki/der"
)

// PolicySet stores the DER value of each OID, excluding its tag and length.
type PolicySet map[string]struct{}

func AnyPolicySet() PolicySet { return PolicySet{kAnyPolicyOid: {}} }

type policyNode struct {
	parentPolicies    []string
	mapped, reachable bool
}

type policyLevel map[string]*policyNode

type levelDetails struct {
	expectedPolicyMap map[string][]string
	hasAnyPolicy      bool
}

// validPolicyGraph follows the inverted expected-policy map in
// verify_certificate_chain.cc. A policy with no parents descends from anyPolicy.
type validPolicyGraph struct {
	levels       []policyLevel
	currentLevel levelDetails
}

func (g *validPolicyGraph) init() {
	g.setNull()
	g.startLevel()
	g.addAnyPolicyNode()
}

func (g *validPolicyGraph) isNull() bool {
	return !g.currentLevel.hasAnyPolicy && (len(g.levels) == 0 || len(g.levels[len(g.levels)-1]) == 0)
}

func (g *validPolicyGraph) setNull() {
	g.levels = nil
	g.currentLevel = levelDetails{}
}

func (g *validPolicyGraph) startLevel() levelDetails {
	if len(g.levels) > 0 {
		for policy, node := range g.levels[len(g.levels)-1] {
			if !node.mapped {
				expected := g.currentLevel.expectedPolicyMap
				expected[policy] = append(expected[policy], policy)
			}
		}
	}
	prev := g.currentLevel
	g.levels = append(g.levels, make(policyLevel))
	g.currentLevel = levelDetails{expectedPolicyMap: make(map[string][]string)}
	return prev
}

func (g *validPolicyGraph) getUserConstrainedPolicySet(initial PolicySet) PolicySet {
	result := make(PolicySet)
	if len(g.levels) == 0 {
		return result
	}
	_, any := initial[kAnyPolicyOid]
	if g.currentLevel.hasAnyPolicy {
		if any {
			return AnyPolicySet()
		}
		for oid := range initial {
			result[oid] = struct{}{}
		}
		return result
	}
	for _, node := range g.levels[len(g.levels)-1] {
		node.reachable = true
	}
	for i := len(g.levels) - 1; i >= 0; i-- {
		for policy, node := range g.levels[i] {
			if !node.reachable {
				continue
			}
			if len(node.parentPolicies) == 0 {
				if _, ok := initial[policy]; any || ok {
					result[policy] = struct{}{}
				}
			} else if i > 0 {
				for _, parent := range node.parentPolicies {
					if n := g.levels[i-1][parent]; n != nil {
						n.reachable = true
					}
				}
			}
		}
	}
	return result
}

func (g *validPolicyGraph) addAnyPolicyNode() { g.currentLevel.hasAnyPolicy = true }

func (g *validPolicyGraph) addNode(policy string, parents []string) {
	g.addNodeReturningIterator(policy, parents)
}

func (g *validPolicyGraph) addNodeWithParentAnyPolicy(policy string) { g.addNode(policy, nil) }

func (g *validPolicyGraph) addPolicyMapping(issuer, subject string) {
	if len(g.levels) == 0 {
		return
	}
	node := g.levels[len(g.levels)-1][issuer]
	if node == nil {
		if !g.currentLevel.hasAnyPolicy {
			return
		}
		node = g.addNodeReturningIterator(issuer, nil)
	}
	node.mapped = true
	expected := g.currentLevel.expectedPolicyMap
	expected[subject] = append(expected[subject], issuer)
}

func (g *validPolicyGraph) deleteNode(policy string) {
	if len(g.levels) > 0 {
		delete(g.levels[len(g.levels)-1], policy)
	}
}

func (g *validPolicyGraph) addNodeReturningIterator(policy string, parents []string) *policyNode {
	level := g.levels[len(g.levels)-1]
	if node := level[policy]; node != nil {
		return node
	}
	node := &policyNode{parentPolicies: parents}
	level[policy] = node
	return node
}

type MTCCosigner struct {
	SignatureAlgorithm SignatureAlgorithm
	Key                der.Input
}

type VerifyCertificateChainDelegate interface {
	IsSignatureAlgorithmAcceptable(SignatureAlgorithm, *CertErrors) bool
	IsPublicKeyAcceptable(*evp.PKey, *CertErrors) bool
	GetVerifyCache() SignatureVerifyCache
	AcceptPreCertificates() bool
	GetMTCCosigner([]byte) *MTCCosigner
	IsCosignatureVerificationResultAcceptable(*MTCAnchor, [][]byte) bool
	IsDebugLogEnabled() bool
	DebugLog(string)
}

type pathVerifier struct {
	validPolicyGraph                                validPolicyGraph
	userConstrainedPolicySet                        PolicySet
	nameConstraintsList                             []*NameConstraints
	explicitPolicy, inhibitAnyPolicy, policyMapping int
	workingPublicKey                                *evp.PKey
	workingNormalizedIssuerName                     string
	workingMTCAnchor                                *MTCAnchor
	maxPathLength                                   int
	delegate                                        VerifyCertificateChainDelegate
}

func (v *pathVerifier) verifyPolicies(cert *ParsedCertificate, target bool, errors *CertErrors) {
	g := &v.validPolicyGraph
	if cert.HasPolicyOIDs && !g.isNull() {
		prev := g.startLevel()
		certHasAnyPolicy := false
		for _, id := range cert.PolicyOIDs {
			oid := string(id)
			if oid == kAnyPolicyOid {
				certHasAnyPolicy = true
				continue
			}
			if parents, ok := prev.expectedPolicyMap[oid]; ok {
				g.addNode(oid, parents)
				delete(prev.expectedPolicyMap, oid)
			} else if prev.hasAnyPolicy {
				g.addNodeWithParentAnyPolicy(oid)
			}
		}
		if certHasAnyPolicy && (v.inhibitAnyPolicy > 0 || !target && isSelfIssued(cert)) {
			for id, parents := range prev.expectedPolicyMap {
				g.addNode(id, parents)
			}
			if prev.hasAnyPolicy {
				g.addAnyPolicyNode()
			}
		}
	}
	if !cert.HasPolicyOIDs {
		g.setNull()
	}
	if v.explicitPolicy == 0 && g.isNull() {
		errors.AddError(kNoValidPolicy)
	}
}

func (v *pathVerifier) verifyPolicyMappings(cert *ParsedCertificate, errors *CertErrors) {
	if !cert.HasPolicyMappings {
		return
	}
	g := &v.validPolicyGraph
	for _, m := range cert.PolicyMappings {
		if string(m.IssuerDomainPolicy) == kAnyPolicyOid || string(m.SubjectDomainPolicy) == kAnyPolicyOid {
			g.setNull()
			errors.AddError(kPolicyMappingAnyPolicy)
			return
		}
	}
	if v.policyMapping > 0 {
		for _, m := range cert.PolicyMappings {
			g.addPolicyMapping(string(m.IssuerDomainPolicy), string(m.SubjectDomainPolicy))
		}
	}
	if v.policyMapping == 0 {
		for _, m := range cert.PolicyMappings {
			g.deleteNode(string(m.IssuerDomainPolicy))
		}
	}
}

func (v *pathVerifier) applyPolicyConstraints(cert *ParsedCertificate) {
	if cert.HasPolicyConstraints {
		if n := cert.PolicyConstraints.RequireExplicitPolicy; n != nil && int(*n) < v.explicitPolicy {
			v.explicitPolicy = int(*n)
		}
		if n := cert.PolicyConstraints.InhibitPolicyMapping; n != nil && int(*n) < v.policyMapping {
			v.policyMapping = int(*n)
		}
	}
	if n := cert.InhibitAnyPolicy; n != nil && int(*n) < v.inhibitAnyPolicy {
		v.inhibitAnyPolicy = int(*n)
	}
}
