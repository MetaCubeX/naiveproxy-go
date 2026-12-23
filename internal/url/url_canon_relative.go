// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_relative.cc in NaiveProxy v154.0.8037.49-5.

package url

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
)

func areSchemesEqual(base, cmp string) bool {
	if len(base) != len(cmp) {
		return false
	}
	for i := 0; i < len(base); i++ {
		if canonicalSchemeChar(cmp[i]) != base[i] {
			return false
		}
	}
	return true
}

func isValidScheme(scheme string) bool {
	if !base.IsASCIIAlpha(scheme[0]) {
		return false
	}
	for i := 1; i < len(scheme); i++ {
		if canonicalSchemeChar(scheme[i]) == 0 {
			return false
		}
	}
	return true
}

func doIsRelativeURL(base string, baseParsed *Parsed, inputURL string, isBaseHierarchical bool, isRelative *bool, relativeComponent *Component) bool {
	*isRelative = false
	begin, end := trimURL(inputURL)
	url := inputURL[begin:end]
	if url == "" {
		if !isBaseHierarchical {
			return false
		}
		*relativeComponent = Component{begin, 0}
		*isRelative = true
		return true
	}

	var scheme Component
	schemeIsEmpty := !doExtractScheme(url, &scheme) || scheme.Len == 0
	if schemeIsEmpty {
		if url[0] != '#' && !isBaseHierarchical {
			return false
		}
		*relativeComponent = makeRange(begin, begin+len(url))
		*isRelative = true
		return true
	}
	urlScheme := scheme.AsViewOn(url)
	if !isValidScheme(urlScheme) {
		if url[0] != '#' && !isBaseHierarchical {
			return false
		}
		*relativeComponent = makeRange(begin, begin+len(url))
		*isRelative = true
		return true
	}
	maybeBaseScheme := baseParsed.scheme.maybeAsViewOn(base)
	if !isStandard(maybeBaseScheme) || !areSchemesEqual(*maybeBaseScheme, urlScheme) {
		return true
	}
	if !isBaseHierarchical {
		return true
	}
	colonOffset := scheme.End()
	if doCompareSchemeComponent(url, scheme, "filesystem") {
		return true
	}
	numSlashes := countConsecutiveSlashesOrBackslashes(url, colonOffset+1)
	if numSlashes == 0 || numSlashes == 1 {
		*isRelative = true
		*relativeComponent = makeRange(begin+colonOffset+1, begin+len(url))
		return true
	}
	return true
}

func copyToLastSlash(spec string, begin, end int, output *CanonOutput) {
	lastSlash := -1
	for i := end - 1; i >= begin; i-- {
		if spec[i] == '/' || spec[i] == '\\' {
			lastSlash = i
			break
		}
	}
	if lastSlash < 0 {
		return
	}
	for i := begin; i <= lastSlash; i++ {
		output.pushBack(spec[i])
	}
}

func copyOneComponent(source string, sourceComponent Component, output *CanonOutput, outputComponent *Component) {
	if !sourceComponent.IsValid() {
		outputComponent.reset()
		return
	}
	outputComponent.Begin = len(*output)
	sourceEnd := sourceComponent.End()
	for i := sourceComponent.Begin; i < sourceEnd; i++ {
		output.pushBack(source[i])
	}
	outputComponent.Len = len(*output) - outputComponent.Begin
}

func doResolveRelativePath(baseURL string, baseParsed *Parsed, relativeURL string, canonMode CanonMode, output *CanonOutput, outParsed *Parsed) bool {
	success := true
	var path, query, ref Component
	parsePath(relativeURL, Component{0, len(relativeURL)}, &path, &query, &ref)
	output.reserveSizeIfNeeded(baseParsed.path.Begin + len(relativeURL))
	if baseParsed.path.IsEmpty() {
		output.append(baseURL[:baseParsed.length()])
	} else if !baseParsed.host.IsValid() {
		output.append(baseURL[:baseParsed.scheme.End()])
		output.append(":")
	} else {
		output.append(baseURL[:baseParsed.path.Begin])
	}
	if path.IsNonempty() {
		truePathBegin := len(*output)
		basePathBegin := baseParsed.path.Begin
		if isSlashOrBackslash(relativeURL[path.Begin]) {
			success = doPath(path.maybeAsViewOn(relativeURL), canonSpecialURL, output, &outParsed.path) && success
		} else {
			pathBegin := len(*output)
			if baseParsed.path.IsEmpty() && !path.IsEmpty() {
				output.pushBack('/')
			}
			copyToLastSlash(baseURL, basePathBegin, baseParsed.path.End(), output)
			success = doPartialPathInternal(path.maybeAsViewOn(relativeURL), pathBegin, canonMode, output) && success
			outParsed.path = makeRange(pathBegin, len(*output))
		}
		if !baseParsed.host.IsValid() && outParsed.path.Len >= 2 && string((*output)[outParsed.path.Begin:outParsed.path.Begin+2]) == "//" {
			priorOutputLength := len(*output)
			output.insert(outParsed.path.Begin, "/.")
			outParsed.path.Begin += len(*output) - priorOutputLength
			truePathBegin = outParsed.path.Begin
		}
		doCanonicalizeQuery(query.maybeAsViewOn(relativeURL), output, &outParsed.query)
		doCanonicalizeRef(ref.maybeAsViewOn(relativeURL), output, &outParsed.ref)
		outParsed.path = makeRange(truePathBegin, outParsed.path.End())
		return success
	}
	copyOneComponent(baseURL, baseParsed.path, output, &outParsed.path)
	if query.IsValid() {
		doCanonicalizeQuery(query.maybeAsViewOn(relativeURL), output, &outParsed.query)
		doCanonicalizeRef(ref.maybeAsViewOn(relativeURL), output, &outParsed.ref)
		return success
	}
	if baseParsed.query.IsValid() {
		output.pushBack('?')
	}
	copyOneComponent(baseURL, baseParsed.query, output, &outParsed.query)
	if ref.IsValid() {
		doCanonicalizeRef(ref.maybeAsViewOn(relativeURL), output, &outParsed.ref)
		return success
	}
	return success
}

func doResolveRelativeHost(baseURL string, baseParsed *Parsed, relativeURL string, output *CanonOutput, outParsed *Parsed) bool {
	schemeType, isStandardScheme := getStandardSchemeType(baseParsed.scheme.maybeAsViewOn(baseURL))
	relativeParsed := newParsedURL()
	if !isStandardScheme {
		doParseAfterNonSpecialScheme(relativeURL, 0, &relativeParsed)
	} else {
		doParseAfterSpecialScheme(relativeURL, 0, &relativeParsed)
	}
	var repl Replacements
	repl.components = newParsedURL()
	repl.setUsername(&relativeURL, relativeParsed.username)
	repl.setPassword(&relativeURL, relativeParsed.password)
	repl.setHost(&relativeURL, relativeParsed.host)
	repl.setPort(&relativeURL, relativeParsed.port)
	repl.setPath(&relativeURL, relativeParsed.path)
	repl.setQuery(&relativeURL, relativeParsed.query)
	repl.setRef(&relativeURL, relativeParsed.ref)
	output.reserveSizeIfNeeded(repl.components.length() + baseParsed.countCharactersBefore(componentUsername, false))
	if !isStandardScheme {
		return replaceNonSpecialURL(baseURL, baseParsed, &repl, output, outParsed)
	}
	return replaceStandardURL(baseURL, baseParsed, &repl, schemeType, output, outParsed)
}

func doResolveRelativeURL(baseURL string, baseParsed *Parsed, relativeURL string, relativeComponent Component, output *CanonOutput, outParsed *Parsed) bool {
	potentiallyDanglingMarkup := outParsed.potentiallyDanglingMarkup
	*outParsed = *baseParsed
	if potentiallyDanglingMarkup {
		outParsed.potentiallyDanglingMarkup = true
	}
	if baseParsed.scheme.IsEmpty() {
		baseLen := baseParsed.length()
		for i := 0; i < baseLen; i++ {
			output.pushBack(baseURL[i])
		}
		return false
	}
	if relativeComponent.IsEmpty() {
		baseLen := baseParsed.length()
		baseLen -= baseParsed.ref.Len + 1
		outParsed.ref.reset()
		output.append(baseURL[:baseLen])
		return true
	}
	relativeURLView := relativeComponent.AsViewOn(relativeURL)
	numSlashes := countConsecutiveSlashesOrBackslashes(relativeURLView, 0)
	// PreambleGetter uses a network origin, never a file base.
	if numSlashes >= 2 {
		return doResolveRelativeHost(baseURL, baseParsed, relativeURLView, output, outParsed)
	}
	return doResolveRelativePath(baseURL, baseParsed, relativeURLView, canonSpecialURL, output, outParsed)
}
