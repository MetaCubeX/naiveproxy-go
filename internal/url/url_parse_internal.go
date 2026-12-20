// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_parse_internal.h in NaiveProxy v154.0.8037.49-5.

package url

func isSlashOrBackslash(ch byte) bool { return ch == '/' || ch == '\\' }

func shouldTrimFromURL(ch byte) bool { return ch <= ' ' }

// GURL's string constructor and Resolve both use trim_path_end=true.
func trimURL(spec string) (begin, end int) {
	end = len(spec)
	for begin < end && shouldTrimFromURL(spec[begin]) {
		begin++
	}
	for begin < end && shouldTrimFromURL(spec[end-1]) {
		end--
	}
	return begin, end
}

func countConsecutiveSlashesOrBackslashes(str string, beginOffset int) int {
	count := 0
	for beginOffset < len(str) && isSlashOrBackslash(str[beginOffset]) {
		beginOffset++
		count++
	}
	return count
}

func isSlash(ch byte) bool { return ch == '/' }

func countConsecutiveSlashes(str string, beginOffset int) int {
	count := 0
	for beginOffset+count < len(str) && isSlash(str[beginOffset+count]) {
		count++
	}
	return count
}
