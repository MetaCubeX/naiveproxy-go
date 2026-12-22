// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_receive_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

type qpackStreamReceiver interface {
	Decode([]byte)
}

type qpackReceiveStream struct {
	*Stream
	receiver qpackStreamReceiver
}

func newQpackReceiveStream(pending *pendingStream, receiver qpackStreamReceiver) *qpackReceiveStream {
	s := &qpackReceiveStream{Stream: newStreamFromPending(pending, true), receiver: receiver}
	s.sequencer.stream = s
	return s
}

func (s *qpackReceiveStream) onStreamReset(rstStreamFrame) {
	s.onUnrecoverableError(qHTTPClosedCriticalStream, "RESET_STREAM received for QPACK receive stream")
}

func (s *qpackReceiveStream) OnDataAvailable() {
	var iov []byte
	for !s.ReadingStopped() {
		iov = s.sequencer.GetReadableRegion()
		if len(iov) == 0 {
			break
		}
		s.receiver.Decode(iov)
		s.sequencer.MarkConsumed(uint64(len(iov)))
		// Static streams survive the synchronous close notification.
		if !s.session.connected() {
			return
		}
	}
}
