// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/net_string_util_icu_alternatives_dummy.cc in NaiveProxy v154.0.8037.49-5.

package base

// Naive builds with use_platform_icu_alternatives. The desktop/Android
// alternative has no Latin-1 converter and never touches the output.
const CharsetLatin1 = ""

func ConvertToUTF8AndNormalize(text, charset string, output *string) bool {
	return false
}
