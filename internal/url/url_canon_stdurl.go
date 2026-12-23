// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_stdurl.cc in NaiveProxy v154.0.8037.49-5.

package url

func doCanonicalizeStandardURL(source *Replacements, schemeType schemeType, output *CanonOutput, newParsed *Parsed) bool {
	parsed := &source.components
	success := doScheme(source.maybeScheme(), output, &newParsed.scheme)
	schemeSupportsUserInfo := schemeType == schemeWithHostPortAndUserInformation
	schemeSupportsPorts := schemeType == schemeWithHostPortAndUserInformation || schemeType == schemeWithHostAndPort
	var haveAuthority bool
	if schemeSupportsUserInfo && (parsed.username.IsValid() || parsed.password.IsValid()) || parsed.host.IsNonempty() || schemeSupportsPorts && parsed.port.IsValid() {
		haveAuthority = true
		if parsed.scheme.IsValid() {
			output.pushBack('/')
			output.pushBack('/')
		}
		if schemeSupportsUserInfo {
			success = doUserInfo(source.maybeUsername(), source.maybePassword(), output, &newParsed.username, &newParsed.password) && success
		} else {
			newParsed.username.reset()
			newParsed.password.reset()
		}
		success = CanonicalizeSpecialHost(source.specUntilHostOrEmpty(), parsed.host, output, &newParsed.host) && success
		if parsed.host.IsEmpty() {
			success = false
		}
		if schemeSupportsPorts {
			defaultPort := DefaultPortForScheme(newParsed.scheme.AsViewOn(string(*output)))
			success = doPort(source.maybePort(), defaultPort, output, &newParsed.port) && success
		} else {
			newParsed.port.reset()
		}
	} else {
		haveAuthority = false
		newParsed.host.reset()
		newParsed.username.reset()
		newParsed.password.reset()
		newParsed.port.reset()
		success = false
	}
	if parsed.path.IsValid() {
		success = doPath(source.maybePath(), canonSpecialURL, output, &newParsed.path) && success
	} else if haveAuthority || parsed.query.IsValid() || parsed.ref.IsValid() {
		newParsed.path = Component{len(*output), 1}
		output.pushBack('/')
	} else {
		newParsed.path.reset()
	}
	doCanonicalizeQuery(source.maybeQuery(), output, &newParsed.query)
	doCanonicalizeRef(source.maybeRef(), output, &newParsed.ref)
	if parsed.potentiallyDanglingMarkup {
		newParsed.potentiallyDanglingMarkup = true
	}
	return success
}

func DefaultPortForScheme(scheme string) int {
	switch len(scheme) {
	case 4:
		if scheme == "http" {
			return 80
		}
	case 5:
		if scheme == "https" {
			return 443
		}
	case 3:
		if scheme == "ftp" {
			return 21
		} else if scheme == "wss" {
			return 443
		}
	case 2:
		if scheme == "ws" {
			return 80
		}
	}
	return PortUnspecified
}

func canonicalizeStandardURL(spec string, parsed Parsed, schemeType schemeType, output *CanonOutput, newParsed *Parsed) bool {
	source := newReplacements(spec, parsed)
	return doCanonicalizeStandardURL(&source, schemeType, output, newParsed)
}

func replaceStandardURL(base string, baseParsed *Parsed, repl *Replacements, schemeType schemeType, output *CanonOutput, newParsed *Parsed) bool {
	overridden := newReplacements(base, *baseParsed)
	setupOverrideComponents(repl, &overridden)
	return doCanonicalizeStandardURL(&overridden, schemeType, output, newParsed)
}
