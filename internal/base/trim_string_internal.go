// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/trim_string_internal.h in NaiveProxy v154.0.8037.49-5.

package base

import "strings"

func trimStringPieceT(input, trimChars string, trimLeading, trimTrailing bool) string {
	begin := 0
	if trimLeading {
		for begin < len(input) && strings.IndexByte(trimChars, input[begin]) >= 0 {
			begin++
		}
	}
	end := len(input)
	if trimTrailing {
		for end > begin && strings.IndexByte(trimChars, input[end-1]) >= 0 {
			end--
		}
	}
	return input[begin:end]
}
