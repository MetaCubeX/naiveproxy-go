// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Select the native errno table for errors from the host transport.

//go:build unix || windows || wasm

package base

import (
	"errors"
	"runtime"
	"syscall"
)

func mapErrno(err error) (NetError, bool) {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return OK, false
	}
	// On Windows, syscall also defines synthetic POSIX codes for
	// non-Winsock errors returned by portable Go implementations.
	if runtime.GOOS == "windows" && errno < 1<<29 {
		return mapSystemErrorWin(errno), true
	}
	return mapSystemErrorPosix(errno), true
}

// The js and wasip1 syscall packages each lack different POSIX names.
// Missing entries are zero, handled before any of these optional cases.
type optionalPosixErrors struct {
	wouldBlock, hostDown, textBusy, users syscall.Errno
}
