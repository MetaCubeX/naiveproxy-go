// Copyright 2024 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of components/version_info/version_info_with_user_agent.cc in NaiveProxy v154.0.8037.49-5.

package version_info

import "github.com/metacubex/naiveproxy-go/internal/base"

func GetProductNameAndVersionForReducedUserAgent() string {
	return base.StrCat([]string{"Chrome/", GetMajorVersionNumber(), ".0.0.0"})
}
