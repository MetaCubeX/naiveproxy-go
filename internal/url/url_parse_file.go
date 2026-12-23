// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_parse_file.cc in NaiveProxy v154.0.8037.49-5.

package url

func findNextSlash(spec string, beginIndex int) int {
	idx := beginIndex
	for idx < len(spec) && !isSlashOrBackslash(spec[idx]) {
		idx++
	}
	return idx
}

func doParseUNC(url string, afterSlashes int, parsed *Parsed) {
	urlLen := len(url)
	nextSlash := findNextSlash(url, afterSlashes)
	if afterSlashes < nextSlash {
		parsed.host = makeRange(afterSlashes, nextSlash)
	} else {
		parsed.host.reset()
	}
	if nextSlash < urlLen {
		parsePath(url, makeRange(nextSlash, urlLen), &parsed.path, &parsed.query, &parsed.ref)
	} else {
		parsed.path.reset()
	}
}

func doParseLocalFile(url string, pathBegin int, parsed *Parsed) {
	parsed.host.reset()
	parsePath(url, makeRange(pathBegin, len(url)), &parsed.path, &parsed.query, &parsed.ref)
}

// Use the Linux client's URL syntax on every host. These are URL components
// received from a peer, never paths to open on the local machine.
func doParseFileURL(url string) Parsed {
	begin, end := trimURL(url)
	url = url[:end]
	numSlashes := countConsecutiveSlashesOrBackslashes(url, begin)
	var afterScheme int
	parsed := newParsedURL()
	if numSlashes == 0 && doExtractScheme(url[begin:], &parsed.scheme) {
		parsed.scheme.Begin += begin
		afterScheme = parsed.scheme.End() + 1
	} else {
		parsed.scheme.reset()
		afterScheme = begin
	}
	if afterScheme == len(url) {
		return parsed
	}
	numSlashes = countConsecutiveSlashesOrBackslashes(url, afterScheme)
	afterSlashes := afterScheme + numSlashes
	if numSlashes == 2 {
		doParseUNC(url, afterSlashes, &parsed)
		return parsed
	}
	pathBegin := afterScheme
	if numSlashes > 0 {
		pathBegin = afterSlashes - 1
	}
	doParseLocalFile(url, pathBegin, &parsed)
	return parsed
}
