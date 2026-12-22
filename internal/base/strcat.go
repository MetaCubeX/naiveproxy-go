// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/strcat.cc and base/strings/strcat_internal.h in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

func strAppendT(dest *strings.Builder, pieces []string) {
	initialSize := dest.Len()
	totalSize := initialSize
	for _, str := range pieces {
		totalSize += len(str)
	}
	// Grow reserves the additional space. WriteString copies directly
	// after the existing prefix, like resize_and_overwrite's write_it.
	dest.Grow(totalSize - initialSize)
	for _, str := range pieces {
		dest.WriteString(str)
	}
}

// StrCat is StrCatT for a span of byte string views.
func StrCat(pieces []string) string {
	var result strings.Builder
	strAppendT(&result, pieces)
	return result.String()
}

func StrAppend(dest *strings.Builder, pieces []string) {
	strAppendT(dest, pieces)
}
