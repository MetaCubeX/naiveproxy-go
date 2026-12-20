// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_icu_alternatives_dummy.cc in NaiveProxy v154.0.8037.49-5.

package url

// NaiveProxy builds the no-ICU alternative.
func idnToASCII(src []uint16, output *[]uint16) bool { return false }
