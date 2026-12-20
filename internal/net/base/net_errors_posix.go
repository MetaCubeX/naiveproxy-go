// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/net_errors_posix.cc in NaiveProxy v154.0.8037.49-5.

//go:build unix || windows || wasm

package base

import "syscall"

func mapSystemErrorPosix(osError syscall.Errno) NetError {
	switch osError {
	// An unavailable errno is represented by zero on js and wasip1.
	case 0:
		return OK
	case syscall.EAGAIN, optionalErrno.wouldBlock:
		return ERR_IO_PENDING
	case syscall.EACCES:
		return ERR_ACCESS_DENIED
	case syscall.ENETDOWN:
		return ERR_INTERNET_DISCONNECTED
	case syscall.ETIMEDOUT:
		return ERR_TIMED_OUT
	case syscall.ECONNRESET, syscall.ENETRESET, syscall.EPIPE:
		return ERR_CONNECTION_RESET
	case syscall.ECONNABORTED:
		return ERR_CONNECTION_ABORTED
	case syscall.ECONNREFUSED:
		return ERR_CONNECTION_REFUSED
	case syscall.EHOSTUNREACH, optionalErrno.hostDown, syscall.ENETUNREACH, syscall.EAFNOSUPPORT:
		return ERR_ADDRESS_UNREACHABLE
	case syscall.EADDRNOTAVAIL:
		return ERR_ADDRESS_INVALID
	case syscall.EMSGSIZE:
		return ERR_MSG_TOO_BIG
	case syscall.ENOTCONN:
		return ERR_SOCKET_NOT_CONNECTED
	case syscall.EISCONN:
		return ERR_SOCKET_IS_CONNECTED
	case syscall.EINVAL:
		return ERR_INVALID_ARGUMENT
	case syscall.EADDRINUSE:
		return ERR_ADDRESS_IN_USE
	case syscall.E2BIG:
		return ERR_INVALID_ARGUMENT
	case syscall.EBADF:
		return ERR_INVALID_HANDLE
	case syscall.EBUSY:
		return ERR_INSUFFICIENT_RESOURCES
	case syscall.ECANCELED:
		return ERR_ABORTED
	case syscall.EDEADLK:
		return ERR_INSUFFICIENT_RESOURCES
	case syscall.EDQUOT:
		return ERR_FILE_NO_SPACE
	case syscall.EEXIST:
		return ERR_FILE_EXISTS
	case syscall.EFAULT:
		return ERR_INVALID_ARGUMENT
	case syscall.EFBIG:
		return ERR_FILE_TOO_BIG
	case syscall.EISDIR:
		return ERR_ACCESS_DENIED
	case syscall.ENAMETOOLONG:
		return ERR_FILE_PATH_TOO_LONG
	case syscall.ENFILE:
		return ERR_INSUFFICIENT_RESOURCES
	case syscall.ENOBUFS:
		return ERR_NO_BUFFER_SPACE
	case syscall.ENODEV:
		return ERR_INVALID_ARGUMENT
	case syscall.ENOENT:
		return ERR_FILE_NOT_FOUND
	case syscall.ENOLCK:
		return ERR_INSUFFICIENT_RESOURCES
	case syscall.ENOMEM:
		return ERR_OUT_OF_MEMORY
	case syscall.ENOSPC:
		return ERR_FILE_NO_SPACE
	case syscall.ENOSYS:
		return ERR_NOT_IMPLEMENTED
	case syscall.ENOTDIR:
		return ERR_FILE_NOT_FOUND
	case syscall.ENOTSUP:
		return ERR_NOT_IMPLEMENTED
	case syscall.EPERM:
		return ERR_ACCESS_DENIED
	case syscall.EROFS:
		return ERR_ACCESS_DENIED
	case optionalErrno.textBusy:
		return ERR_ACCESS_DENIED
	case optionalErrno.users:
		return ERR_INSUFFICIENT_RESOURCES
	case syscall.EMFILE:
		return ERR_INSUFFICIENT_RESOURCES
	case syscall.ENOPROTOOPT:
		return ERR_NOT_IMPLEMENTED
	default:
		return ERR_FAILED
	}
}
