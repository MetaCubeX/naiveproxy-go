// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/frames/quic_stream_frame.cc in NaiveProxy v154.0.8037.49-5.

package core

// NewStreamFrame borrows data for synchronous delivery to OnStreamFrame.
func NewStreamFrame(streamID uint32, fin bool, offset uint64, data []byte) quicFrame {
	return newStreamFrame(streamID, fin, offset, data, uint16(len(data)))
}

func newStreamFrame(streamID uint32, fin bool, offset uint64, data []byte, dataLength uint16) quicFrame {
	return quicFrame{typ: frameStream, fin: fin, dataLength: dataLength, id: streamID, data: data, offset: offset}
}
