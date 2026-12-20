// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// System errors carried by Go's net.Conn and the host dialer.

package base

import (
	"context"
	"errors"
	"io"
	"net"
)

// MapSystemError unwraps errors returned by the host before applying
// Chromium's OS-specific errno table. EAGAIN also reports Timeout on some
// systems, so the more precise OS error has to take precedence.
func MapSystemError(err error) NetError {
	var code NetError
	var timeout net.Error
	switch {
	case err == nil:
		return OK
	case errors.As(err, &code):
		return code
	case errors.Is(err, context.Canceled), errors.Is(err, net.ErrClosed):
		return ERR_ABORTED
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return ERR_CONNECTION_CLOSED
	case errors.Is(err, io.ErrClosedPipe):
		return ERR_CONNECTION_RESET
	}
	if mapped, ok := mapErrno(err); ok {
		return mapped
	}
	if errors.As(err, &timeout) && timeout.Timeout() {
		return ERR_TIMED_OUT
	}
	return ERR_FAILED
}
