// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_filesystemurl.cc in NaiveProxy v154.0.8037.49-5.

package url

func doCanonicalizeFileSystemURL(spec string, source *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	newParsed.username.reset()
	newParsed.password.reset()
	newParsed.host.reset()
	newParsed.port.reset()
	innerParsed := source.components.innerParsed
	newInnerParsed := newParsedURL()
	newParsed.scheme.Begin = len(*output)
	output.append("filesystem:")
	newParsed.scheme.Len = 10
	if innerParsed == nil || !innerParsed.scheme.IsValid() {
		return false
	}
	success := true
	if doCompareSchemeComponent(spec, innerParsed.scheme, "file") {
		newInnerParsed.scheme.Begin = len(*output)
		output.append("file://")
		newInnerParsed.scheme.Len = 4
		success = doPath(innerParsed.path.maybeAsViewOn(spec), canonSpecialURL, output, &newInnerParsed.path)
	} else if innerSchemeType, ok := getStandardSchemeType(innerParsed.scheme.maybeAsViewOn(spec)); ok {
		if innerSchemeType == schemeWithHostPortAndUserInformation {
			innerSchemeType = schemeWithHostAndPort
		}
		success = canonicalizeStandardURL(spec, *innerParsed, innerSchemeType, output, &newInnerParsed)
	} else {
		return false
	}
	success = newInnerParsed.path.Len > 1 && success
	success = doPath(source.maybePath(), canonSpecialURL, output, &newParsed.path) && success
	doCanonicalizeQuery(source.maybeQuery(), output, &newParsed.query)
	doCanonicalizeRef(source.maybeRef(), output, &newParsed.ref)
	if success {
		newParsed.innerParsed = &newInnerParsed
	}
	return success
}

func canonicalizeFileSystemURL(spec string, parsed Parsed, output *CanonOutput, newParsed *Parsed) bool {
	source := newReplacements(spec, parsed)
	return doCanonicalizeFileSystemURL(spec, &source, output, newParsed)
}

func replaceFileSystemURL(base string, baseParsed *Parsed, repl *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	overridden := newReplacements(base, *baseParsed)
	setupOverrideComponents(repl, &overridden)
	return doCanonicalizeFileSystemURL(base, &overridden, output, newParsed)
}
