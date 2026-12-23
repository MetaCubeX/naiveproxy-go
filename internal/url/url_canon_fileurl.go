// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_fileurl.cc in NaiveProxy v154.0.8037.49-5.

package url

func isLocalhost(host *string) bool { return host != nil && *host == "localhost" }

func doFindWindowsDriveLetter(path *string) int {
	if path == nil {
		return -1
	}
	driveLetterPos := doesContainWindowsDriveSpecUntil(*path, 0, len(*path))
	if driveLetterPos == -1 {
		return -1
	}
	subPath := makeRange(0, driveLetterPos)
	var output CanonOutput
	var outputPath Component
	success := doPath(subPath.maybeAsViewOn(*path), canonSpecialURL, &output, &outputPath)
	if !success || outputPath.Len != 1 || output[outputPath.Begin] != '/' {
		return -1
	}
	return driveLetterPos
}

func doFileCanonicalizePath(path *string, output *CanonOutput, outPath *Component) bool {
	outPath.Begin = len(*output)
	success := true
	if path != nil && len(*path) > 0 {
		var fakeOutputPath Component
		success = doPath(path, canonSpecialURL, output, &fakeOutputPath)
	} else {
		output.pushBack('/')
	}
	outPath.Len = len(*output) - outPath.Begin
	return success
}

func doCanonicalizeFileURL(source *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	newParsed.username.reset()
	newParsed.password.reset()
	newParsed.port.reset()
	newParsed.scheme.Begin = len(*output)
	output.append("file://")
	newParsed.scheme.Len = 4

	// Chromium drops localhost before a drive letter on all platforms.
	hostRange := source.components.host
	if isLocalhost(source.maybeHost()) && doFindWindowsDriveLetter(source.maybePath()) != -1 {
		hostRange.reset()
	}
	success := canonicalizeFileHost(source.specUntilHostOrEmpty(), hostRange, output, &newParsed.host)
	success = doFileCanonicalizePath(source.maybePath(), output, &newParsed.path) && success
	doCanonicalizeQuery(source.maybeQuery(), output, &newParsed.query)
	doCanonicalizeRef(source.maybeRef(), output, &newParsed.ref)
	return success
}

func canonicalizeFileURL(spec string, parsed Parsed, output *CanonOutput, newParsed *Parsed) bool {
	source := newReplacements(spec, parsed)
	return doCanonicalizeFileURL(&source, output, newParsed)
}

func replaceFileURL(base string, baseParsed *Parsed, repl *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	overridden := newReplacements(base, *baseParsed)
	setupOverrideComponents(repl, &overridden)
	return doCanonicalizeFileURL(&overridden, output, newParsed)
}
