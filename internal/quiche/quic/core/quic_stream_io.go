// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go buffer lifetime bindings for QuicStream.

package core

// Go callers may retain a handle after the connection is gone. Drop
// references while keeping any already borrowed region valid.
func (st *Stream) releaseTransportState() {
	st.writeSideClosed = true
	st.readSideClosed = true
	st.sequencer.releaseBuffer()
	st.sendBuffer = streamSendBufferInlining{}
	st.sequencer.stream = st
	st.finOutstanding, st.finLost = false, false
}
