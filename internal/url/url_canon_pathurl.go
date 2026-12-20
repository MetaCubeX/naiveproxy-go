// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_pathurl.cc in NaiveProxy v154.0.8037.49-5.

package url

func doCanonicalizePathComponent(source *string, separator byte, output *CanonOutput, newComponent *Component) {
	if source != nil {
		sourceValue := *source
		if separator != 0 {
			output.pushBack(separator)
		}
		newComponent.Begin = len(*output)
		for i := 0; i < len(sourceValue); i++ {
			uch := sourceValue[i]
			if isInC0ControlPercentEncodeSet(uch) {
				*output = appendUTF8EscapedChar(*output, sourceValue, &i)
			} else {
				output.pushBack(uch)
			}
		}
		newComponent.Len = len(*output) - newComponent.Begin
	} else {
		newComponent.reset()
	}
}

func doCanonicalizePathURL(source *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	success := doScheme(source.maybeScheme(), output, &newParsed.scheme)
	newParsed.username.reset()
	newParsed.password.reset()
	newParsed.host.reset()
	newParsed.port.reset()
	doCanonicalizePathComponent(source.maybePath(), 0, output, &newParsed.path)
	doCanonicalizeQuery(source.maybeQuery(), output, &newParsed.query)
	doCanonicalizeRef(source.maybeRef(), output, &newParsed.ref)
	return success
}

func canonicalizePathURL(spec string, parsed Parsed, output *CanonOutput, newParsed *Parsed) bool {
	source := newReplacements(spec, parsed)
	return doCanonicalizePathURL(&source, output, newParsed)
}

func replacePathURL(base string, baseParsed *Parsed, repl *Replacements, output *CanonOutput, newParsed *Parsed) bool {
	overridden := newReplacements(base, *baseParsed)
	setupOverrideComponents(repl, &overridden)
	return doCanonicalizePathURL(&overridden, output, newParsed)
}
