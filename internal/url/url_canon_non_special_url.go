// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_non_special_url.cc in NaiveProxy v154.0.8037.49-5.

package url

func doCanonicalizeNonSpecialURL(source *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	success := doScheme(source.maybeScheme(), output, &newParsed.scheme)
	parsed := source.components
	haveAuthority := parsed.username.IsValid() || parsed.password.IsValid() || parsed.host.IsValid() || parsed.port.IsValid()
	if haveAuthority {
		if parsed.scheme.IsValid() {
			output.pushBack('/')
			output.pushBack('/')
		}
		if parsed.host.IsNonempty() {
			success = doUserInfo(source.maybeUsername(), source.maybePassword(), output, &newParsed.username, &newParsed.password) && success
		} else {
			newParsed.username.reset()
			newParsed.password.reset()
		}
		if parsed.host.IsValid() {
			success = canonicalizeNonSpecialHost(source.specUntilHostOrEmpty(), parsed.host, output, &newParsed.host) && success
		} else {
			newParsed.host.reset()
			success = false
		}
		if parsed.host.IsNonempty() {
			success = doPort(source.maybePort(), PortUnspecified, output, &newParsed.port) && success
		} else {
			newParsed.port.reset()
		}
	} else {
		newParsed.host.reset()
		newParsed.username.reset()
		newParsed.password.reset()
		newParsed.port.reset()
	}
	if parsed.path.IsValid() {
		if !parsed.host.IsValid() && parsed.path.IsEmpty() {
			newParsed.path.Begin = len(*output)
			output.pushBack('/')
			newParsed.path.Len = len(*output) - newParsed.path.Begin
		} else {
			success = doPath(source.maybePath(), canonNonSpecialURL, output, &newParsed.path) && success
			if !parsed.host.IsValid() && newParsed.path.Len >= 2 && string((*output)[newParsed.path.Begin:newParsed.path.Begin+2]) == "//" {
				priorOutputLength := len(*output)
				output.insert(newParsed.path.Begin, "/.")
				newParsed.path.Begin += len(*output) - priorOutputLength
			}
		}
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

func canonicalizeNonSpecialURL(spec string, parsed Parsed, output *CanonOutput, newParsed *Parsed) bool {
	newParsed.hasOpaquePath = parsed.hasOpaquePath
	if parsed.hasOpaquePath {
		return canonicalizePathURL(spec, parsed, output, newParsed)
	}
	source := newReplacements(spec, parsed)
	return doCanonicalizeNonSpecialURL(&source, output, newParsed)
}

func replaceNonSpecialURL(base string, baseParsed *Parsed, repl *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	newParsed.hasOpaquePath = baseParsed.hasOpaquePath
	if baseParsed.hasOpaquePath {
		return replacePathURL(base, baseParsed, repl, output, newParsed)
	}
	overridden := newReplacements(base, *baseParsed)
	setupOverrideComponents(repl, &overridden)
	return doCanonicalizeNonSpecialURL(&overridden, output, newParsed)
}
