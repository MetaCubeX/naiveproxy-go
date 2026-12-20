// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Optional syscall names used by mapSystemErrorPosix on Unix and Windows.

//go:build unix || windows

package base

import "syscall"

var optionalErrno = optionalPosixErrors{
	wouldBlock: syscall.EWOULDBLOCK,
	hostDown:   syscall.EHOSTDOWN,
	textBusy:   syscall.ETXTBSY,
	users:      syscall.EUSERS,
}
