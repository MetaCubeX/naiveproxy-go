// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go I/O for net/quic/quic_chromium_client_stream.cc in NaiveProxy v154.0.8037.49-5.

package quic

// A refused Fast Open read returns its borrowed buffer to the relay.
// The owner can disconnect from the read callback, leaving writes intact
// until then.
func (h *streamHandle) CancelReadBody() {
	h.readBodyCallback, h.readBodyBuffer = nil, nil
}

func (h *streamHandle) CloseWrite() error {
	st := h.stream
	if st == nil {
		return h.err
	}
	if st.FinBuffered() || st.WriteSideClosed() {
		return nil
	}
	// Use the same stream write as a request body. A buffered FIN needs
	// no additional write callback and must not replace a pending one.
	if st.session.SpdySession.Err() == nil {
		st.writeStreamData(nil, true)
	}
	if err := st.session.SpdySession.Err(); err != nil {
		return err
	}
	// CloseWrite is a Go half-close. If the peer already reset its half,
	// release the socket handle now. The stream still owns a buffered FIN
	// and receives OnClose when QUIC actually sends it.
	if h.stream != nil && st.ReadSideClosed() {
		h.onClose()
		st.handle = nil
	}
	return nil
}
