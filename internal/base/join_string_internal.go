// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/join_string_internal.h and base/strings/string_util.h in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

// JoinString is JoinStringT for a span of byte strings.
func JoinString(parts []string, sep string) string {
	if len(parts) == 0 {
		return ""
	}
	totalSize := (len(parts) - 1) * len(sep)
	for _, part := range parts {
		totalSize += len(part)
	}
	var result strings.Builder
	result.Grow(totalSize)
	first := true
	for _, part := range parts {
		if !first {
			result.WriteString(sep)
		}
		result.WriteString(part)
		first = false
	}
	return result.String()
}
