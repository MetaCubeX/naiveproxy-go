// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_util.cc in NaiveProxy v154.0.8037.49-5.

package url

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
)

type schemeType uint8

const (
	schemeWithHostPortAndUserInformation schemeType = iota
	schemeWithHostAndPort
	schemeWithHost
	schemeWithoutAuthority
)

type schemeWithType struct {
	scheme string
	kind   schemeType
}

// SchemeRegistry::standard_schemes followed by the three registrations in
// net/tools/naive/naive_proxy_bin.cc. They are fixed before the first URL.
var standardSchemes = [...]schemeWithType{
	{"https", schemeWithHostPortAndUserInformation},
	{"http", schemeWithHostPortAndUserInformation},
	{"file", schemeWithHost},
	{"ftp", schemeWithHostPortAndUserInformation},
	{"wss", schemeWithHostPortAndUserInformation},
	{"ws", schemeWithHostPortAndUserInformation},
	{"filesystem", schemeWithoutAuthority},
	{"quic", schemeWithHostPortAndUserInformation},
	{"socks", schemeWithHostPortAndUserInformation},
	{"redir", schemeWithHostAndPort},
}

var referrerSchemes = [...]schemeWithType{
	{"https", schemeWithHostPortAndUserInformation},
	{"http", schemeWithHostPortAndUserInformation},
}

var opaqueNonSpecialSchemes = [...]string{"android", "drivefs", "chromeos-steam", "steam", "materialized-view"}

type whitespaceRemovalPolicy uint8

const (
	removeWhitespace whitespaceRemovalPolicy = iota
	doNotRemoveWhitespace
)

func doCompareSchemeComponent(spec string, component Component, compareTo string) bool {
	if component.IsEmpty() {
		return compareTo == ""
	}
	return base.EqualsCaseInsensitiveASCII(component.AsViewOn(spec), compareTo)
}

func doIsInSchemes(input *string, schemes []schemeWithType) (schemeType, bool) {
	if input == nil || *input == "" {
		return 0, false
	}
	inputValue := *input
	for _, schemeWithType := range schemes {
		if base.EqualsCaseInsensitiveASCII(inputValue, schemeWithType.scheme) {
			return schemeWithType.kind, true
		}
	}
	return 0, false
}

func doIsStandard(input *string) (schemeType, bool) {
	return doIsInSchemes(input, standardSchemes[:])
}

func doIsOpaqueNonSpecial(spec string, scheme Component) bool {
	if scheme.IsEmpty() {
		return false
	}
	schemeView := scheme.AsViewOn(spec)
	for _, s := range opaqueNonSpecialSchemes {
		if base.EqualsCaseInsensitiveASCII(schemeView, s) {
			return true
		}
	}
	return false
}

func doCanonicalize(spec string, whitespacePolicy whitespaceRemovalPolicy, output *CanonOutput, outputParsed *Parsed) bool {
	begin, end := trimURL(spec)
	spec = spec[begin:end]
	output.reserveSizeIfNeeded(len(spec))
	if whitespacePolicy == removeWhitespace {
		spec = doRemoveURLWhitespace(spec, &outputParsed.potentiallyDanglingMarkup)
	}
	var scheme Component
	if !doExtractScheme(spec, &scheme) {
		return false
	}

	var success bool
	if doCompareSchemeComponent(spec, scheme, "file") {
		success = canonicalizeFileURL(spec, doParseFileURL(spec), output, outputParsed)
	} else if doCompareSchemeComponent(spec, scheme, "filesystem") {
		success = canonicalizeFileSystemURL(spec, doParseFileSystemURL(spec), output, outputParsed)
	} else if schemeType, standard := doIsStandard(scheme.maybeAsViewOn(spec)); standard {
		success = canonicalizeStandardURL(spec, doParseStandardURL(spec), schemeType, output, outputParsed)
	} else {
		if !doIsOpaqueNonSpecial(spec, scheme) {
			success = canonicalizeNonSpecialURL(spec, doParseNonSpecialURL(spec), output, outputParsed)
		} else {
			success = canonicalizePathURL(spec, doParsePathURL(spec), output, outputParsed)
		}
	}
	return success
}

func doResolveRelative(baseSpec string, baseParsed *Parsed, inRelative string, output *CanonOutput, outputParsed *Parsed) bool {
	relative := doRemoveURLWhitespace(inRelative, &outputParsed.potentiallyDanglingMarkup)
	baseIsAuthorityBased := false
	baseIsHierarchical := false
	if baseSpec != "" && baseParsed.scheme.IsNonempty() {
		afterScheme := baseParsed.scheme.End() + 1
		numSlashes := countConsecutiveSlashesOrBackslashes(baseSpec, afterScheme)
		baseIsAuthorityBased = numSlashes > 1
		baseIsHierarchical = numSlashes > 0
	}
	isHierarchicalBase := baseParsed.scheme.IsNonempty() && !baseParsed.hasOpaquePath
	var isRelative bool
	var relativeComponent Component
	if !doIsRelativeURL(baseSpec, baseParsed, relative, baseIsHierarchical || isHierarchicalBase, &isRelative, &relativeComponent) {
		return false
	}
	if isRelative && baseIsAuthorityBased && !isHierarchicalBase {
		baseParsedAuthority := doParseStandardURL(baseSpec)
		if baseParsedAuthority.host.IsNonempty() {
			var temporaryOutput CanonOutput
			didResolveSucceed := doResolveRelativeURL(baseSpec, &baseParsedAuthority, relative, relativeComponent, &temporaryOutput, outputParsed)
			doCanonicalize(string(temporaryOutput), removeWhitespace, output, outputParsed)
			return didResolveSucceed
		}
	} else if isRelative {
		return doResolveRelativeURL(baseSpec, baseParsed, relative, relativeComponent, output, outputParsed)
	}
	return doCanonicalize(relative, doNotRemoveWhitespace, output, outputParsed)
}

// The client replaces user info and relative authorities. Neither
// operation overrides the scheme.
func doReplaceComponents(spec string, parsed *Parsed, repl *Replacements, output *CanonOutput, outParsed *Parsed) bool {
	output.reserveSizeIfNeeded(len(spec))
	if doCompareSchemeComponent(spec, parsed.scheme, "file") {
		return replaceFileURL(spec, parsed, repl, output, outParsed)
	}
	if doCompareSchemeComponent(spec, parsed.scheme, "filesystem") {
		return replaceFileSystemURL(spec, parsed, repl, output, outParsed)
	}
	if schemeType, isStandard := doIsStandard(parsed.scheme.maybeAsViewOn(spec)); isStandard {
		return replaceStandardURL(spec, parsed, repl, schemeType, output, outParsed)
	}
	if !doIsOpaqueNonSpecial(spec, parsed.scheme) {
		return replaceNonSpecialURL(spec, parsed, repl, output, outParsed)
	}
	return replacePathURL(spec, parsed, repl, output, outParsed)
}

func isStandard(scheme *string) bool {
	_, ok := doIsStandard(scheme)
	return ok
}

func getStandardSchemeType(scheme *string) (schemeType, bool) {
	return doIsStandard(scheme)
}

func isReferrerScheme(scheme *string) bool {
	_, ok := doIsInSchemes(scheme, referrerSchemes[:])
	return ok
}
