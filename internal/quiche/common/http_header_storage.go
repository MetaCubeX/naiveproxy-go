// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/http/http_header_storage.cc in NaiveProxy v154.0.8037.49-5.

package common

import "strings"

// writeFragments returns the immutable string owned by HeaderValue. Grow
// reserves the exact capacity requested from the arena by WriteFragments.
func writeFragments(fragments []string, separator string) string {
	if len(fragments) == 0 {
		return ""
	}
	totalSize := len(separator) * (len(fragments) - 1)
	for _, fragment := range fragments {
		totalSize += len(fragment)
	}

	var dst strings.Builder
	dst.Grow(totalSize)
	join(&dst, fragments, separator)
	return dst.String()
}

func join(dst *strings.Builder, fragments []string, separator string) int {
	if len(fragments) == 0 {
		return 0
	}
	originalDst := dst.Len()
	dst.WriteString(fragments[0])
	for _, fragment := range fragments[1:] {
		dst.WriteString(separator)
		dst.WriteString(fragment)
	}
	return dst.Len() - originalDst
}
