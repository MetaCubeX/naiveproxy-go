// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/next_proto.cc in NaiveProxy v154.0.8037.49-5.

package ssl

// NextProtoFromString. The zero value of the Go token denotes kProtoUnknown.
func nextProtoFromString(proto string) string {
	if proto == "http/1.1" {
		return "http/1.1"
	}
	if proto == "h2" {
		return "h2"
	}
	if proto == "quic" || proto == "hq" {
		return "quic"
	}
	return ""
}
