// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go transport bindings for net/spdy/spdy_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http

import (
	netbase "github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
)

func (st *spdyStream) closedError() error {
	if st.closeErr != nil {
		return st.closeErr
	}
	return netbase.ERR_CONNECTION_CLOSED
}

func (st *spdyStream) Transport() netbase.StreamSocket { return st.session.conn }

func (st *spdyStream) PendingSendData() *netbase.DrainableIOBuffer {
	return st.pendingSendData
}

func (st *spdyStream) FinInFlight() bool {
	return st.pendingSendData != nil && st.pendingSendStatus == spdy.NoMoreDataToSend && st.session.inFlightWriteStream == st
}
