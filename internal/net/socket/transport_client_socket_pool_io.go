// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/socket/transport_client_socket_pool.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"net"
	"time"
)

// Keep the host dialer's values, but give a shared job its own deadline
// and cancellation (Go 1.20). Its first caller may already have received
// another job's result when this connection finally completes.
type JobValues struct{ context.Context }

func (JobValues) Deadline() (time.Time, bool) { return time.Time{}, false }
func (JobValues) Done() <-chan struct{}       { return nil }
func (JobValues) Err() error                  { return nil }

// Removing a job destroys it on the network sequence. A host operation
// which completes later releases its own result.
func (p *Pool) Close() {
	p.runner.Call(p.shutdown)
}

func (p *Pool) shutdown() {
	p.closed = true
	p.flushWithError(net.ErrClosed)
	p.groupMap = nil
}
