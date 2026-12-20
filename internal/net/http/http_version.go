// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_version.h in NaiveProxy v154.0.8037.49-5.

package http

type Version uint32

const (
	HTTP09 Version = 9
	HTTP10 Version = 1 << 16
	HTTP11 Version = 1<<16 | 1
	HTTP20 Version = 2 << 16
)

func newVersion(major, minor uint16) Version {
	return Version(uint32(major)<<16 | uint32(minor))
}
