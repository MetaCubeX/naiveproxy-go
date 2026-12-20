// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_proxy_client_socket.cc and net/quic/quic_proxy_client_socket.cc (pending headers) in NaiveProxy v154.0.8037.49-5.

package http

import (
	"fmt"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// The two proxy sockets use std::optional<bool> read_headers_pending_.
// The header callbacks test presence. OnIOComplete tests equality to false.
type optionalBool uint8

const (
	optionalUnset optionalBool = iota
	optionalFalse
	optionalTrue
)

// Preserve the cause of a refused CONNECT for errors.Is in the Go relay.
func disconnectedError(err error) error {
	if err == nil {
		return base.ERR_SOCKET_NOT_CONNECTED
	}
	return fmt.Errorf("%w: %w", base.ERR_SOCKET_NOT_CONNECTED, err)
}
