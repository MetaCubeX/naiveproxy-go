// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_file.h in NaiveProxy v154.0.8037.49-5.

package url

import "github.com/metacubex/naiveproxy-go/internal/base"

func isWindowsDriveSeparator(ch byte) bool { return ch == ':' || ch == '|' }

func doesContainWindowsDriveSpecUntil(spec string, startOffset, maxOffset int) int {
	specLen := len(spec)
	if specLen < 2 || startOffset > specLen-2 {
		return -1
	}
	if maxOffset > specLen-2 {
		maxOffset = specLen - 2
	}
	for offset := startOffset; offset <= maxOffset; offset++ {
		if !base.IsASCIIAlpha(spec[offset]) {
			continue
		}
		if !isWindowsDriveSeparator(spec[offset+1]) {
			continue
		}
		return offset
	}
	return -1
}
