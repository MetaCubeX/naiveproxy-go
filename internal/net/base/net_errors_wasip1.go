// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/net_errors_posix.cc in NaiveProxy v154.0.8037.49-5.

//go:build wasip1

package base

import "syscall"

var optionalErrno = optionalPosixErrors{textBusy: syscall.ETXTBSY}
