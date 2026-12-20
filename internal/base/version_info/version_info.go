// Copyright 2015 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/version_info/version_info.{h,cc} in NaiveProxy v154.0.8037.49-5.

package version_info

import "github.com/metacubex/naiveproxy-go/internal/base"

func GetProductName() string { return productName }

func GetVersionNumber() string { return productVersion }

func GetMajorVersionNumberAsInt() int {
	if !GetVersion().IsValid() {
		panic("invalid product version")
	}
	return int(GetVersion()[0])
}

func GetMajorVersionNumber() string {
	return base.NumberToString(GetMajorVersionNumberAsInt())
}

var version = base.NewVersion(GetVersionNumber())

func GetVersion() base.Version { return version }

// The reference uses BUILDFLAG(IS_LINUX) on every Go host.
func GetOSType() string { return "Linux" }
