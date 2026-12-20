// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_receive_stream.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

// StreamSequencer provides QUICHE's readable span and receive-window update.
// core.Stream.GetReadableRegion includes the reading_stopped() check.
// A FIN inherited from PendingStream still permits decoding buffered bytes.
type StreamSequencer interface {
	GetReadableRegion() []byte
	MarkConsumed(uint64)
}

type ReceiveSession interface {
	IsConnected() bool
}

type StreamReceiver interface {
	Decode([]byte)
}

type ReceiveStream struct {
	sequencer StreamSequencer
	session   ReceiveSession
	receiver  StreamReceiver
}

func NewReceiveStream(pending StreamSequencer, session ReceiveSession, receiver StreamReceiver) *ReceiveStream {
	return &ReceiveStream{sequencer: pending, session: session, receiver: receiver}
}

func (s *ReceiveStream) OnDataAvailable() {
	var iov []byte
	for s.session.IsConnected() {
		iov = s.sequencer.GetReadableRegion()
		if len(iov) == 0 {
			return
		}
		s.receiver.Decode(iov)
		s.sequencer.MarkConsumed(uint64(len(iov)))
	}
}
