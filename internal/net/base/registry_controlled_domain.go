// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/registry_controlled_domains/registry_controlled_domain.cc in NaiveProxy v154.0.8037.49-5.

package base

import (
	_ "embed"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/url"
)

//go:embed effective_tld_names.dafsa
var graph []byte

type mappedHostComponent struct {
	originalBegin, originalEnd   int
	canonicalBegin, canonicalEnd int
	isCanonical                  bool
}

type registryResult struct {
	registry             string
	isRegistryIdentifier bool
}

func getRegistryInTrimmedHost(host string, includeUnknown, includePrivate bool) registryResult {
	match, ok := lookupSuffixInReversedSet(graph, includePrivate, host)
	if !ok {
		if includeUnknown {
			if dot := strings.LastIndexByte(host, '.'); dot >= 0 {
				return registryResult{host[dot+1:], false}
			}
		}
		return registryResult{}
	}
	length := len(match.suffix)
	base.Check(length <= len(host), "registry suffix longer than host")
	if match.tags&ruleWildcard != 0 {
		if length == len(host) {
			return registryResult{"", true}
		}
		base.Check(length+2 <= len(host), "missing label before wildcard registry")
		base.Check(host[len(host)-length-1] == '.', "missing wildcard label boundary")
		precedingDot := strings.LastIndexByte(host[:len(host)-length-1], '.')
		if precedingDot < 0 {
			return registryResult{"", true}
		}
		return registryResult{host[precedingDot+1:], false}
	}
	if match.tags&ruleException != 0 {
		firstDot := strings.IndexByte(match.suffix, '.')
		base.Check(firstDot >= 0, "invalid registry exception rule")
		return registryResult{match.suffix[firstDot+1:], false}
	}
	if length == len(host) {
		return registryResult{"", true}
	}
	return registryResult{match.suffix, false}
}

func getRegistryImpl(host string, includeUnknown, includePrivate bool) (registryResult, bool) {
	if host == "" {
		return registryResult{}, false
	}
	trimmedHost := strings.TrimLeft(host, ".")
	if trimmedHost == "" {
		return registryResult{}, true
	}
	trimmedHost = strings.TrimSuffix(trimmedHost, ".")
	output := getRegistryInTrimmedHost(trimmedHost, includeUnknown, includePrivate)
	if output.registry == "" {
		return output, true
	}
	if strings.HasSuffix(host, ".") {
		output.registry = host[len(host)-len(output.registry)-1:]
	}
	return output, true
}

// doPermissiveGetHostRegistry keeps the offsets of the original UTF-8 labels
// so that a match in the canonical host can be returned in the input spelling.
func doPermissiveGetHostRegistry(host string, includeUnknown, includePrivate bool) (string, bool) {
	canonOutput := make(url.CanonOutput, 0, len(host))
	var components []mappedHostComponent
	for current := 0; current < len(host); current++ {
		begin := current
		dot := strings.IndexByte(host[begin:], '.')
		if dot < 0 {
			current = len(host)
		} else {
			current = begin + dot
		}

		mapping := mappedHostComponent{
			originalBegin: begin, originalEnd: current,
			canonicalBegin: len(canonOutput), isCanonical: true,
		}
		hostView := host[begin:current]
		if !url.CanonicalizeHostSubstring(hostView, &canonOutput) {
			// AppendInvalidString appends the original bytes after any output
			// the failed canonicalization may already have written.
			canonOutput = append(canonOutput, hostView...)
			mapping.isCanonical = false
		}
		mapping.canonicalEnd = len(canonOutput)
		components = append(components, mapping)
		if current < len(host) {
			canonOutput = append(canonOutput, '.')
		}
	}
	canonicalHost := string(canonOutput)
	result, ok := getRegistryImpl(canonicalHost, includeUnknown, includePrivate)
	if !ok {
		return "", false
	}
	canonicalRCD := result.registry
	if canonicalRCD == "" {
		return "", true
	}

	canonicalRCDBegin := len(canonicalHost) - len(canonicalRCD)
	for _, mapping := range components {
		if canonicalRCDBegin == mapping.canonicalBegin {
			return host[mapping.originalBegin:], true
		}
		if canonicalRCDBegin >= mapping.canonicalEnd {
			continue
		}
		if !mapping.isCanonical {
			continue
		}

		// An escaped dot can put the match inside an original label.
		for currentTry := mapping.originalEnd - 1; currentTry >= mapping.originalBegin; currentTry-- {
			var tryOutput url.CanonOutput
			if !url.CanonicalizeHostSubstring(host[currentTry:mapping.originalEnd], &tryOutput) {
				continue
			}
			if string(tryOutput) == canonicalRCD {
				return host[currentTry:], true
			}
		}
	}
	return "", true
}

func HostHasRegistryControlledDomain(host string, includeUnknown, includePrivate bool) bool {
	canonHost, hostInfo := CanonicalizeHost(host)

	var rcd string
	var ok bool
	switch hostInfo.Family {
	case url.IPv4, url.IPv6:
		return false
	case url.Broken:
		rcd, ok = doPermissiveGetHostRegistry(host, includeUnknown, includePrivate)
	case url.Neutral:
		var result registryResult
		result, ok = getRegistryImpl(canonHost, includeUnknown, includePrivate)
		rcd = result.registry
	}
	return ok && rcd != ""
}

func hostIsRegistryIdentifier(canonHost string, includePrivate bool) bool {
	base.Check(canonHost != "", "empty canonical host")
	canonicalized, hostInfo := CanonicalizeHost(canonHost)
	base.Check(canonicalized == canonHost, "registry lookup requires a canonical host")
	base.Check(hostInfo.Family == url.Neutral, "registry lookup requires a hostname")
	result, _ := getRegistryImpl(canonHost, false, includePrivate)
	return result.isRegistryIdentifier
}

// GetCanonicalHostRegistry distinguishes an absent host from a host with
// no matching registry.
func GetCanonicalHostRegistry(canonHost string, includeUnknown, includePrivate bool) (string, bool) {
	result, ok := getRegistryImpl(canonHost, includeUnknown, includePrivate)
	return result.registry, ok
}
