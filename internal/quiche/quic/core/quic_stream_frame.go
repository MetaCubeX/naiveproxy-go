// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/frames/quic_stream_frame.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

// STREAM borrows the packet data until OnStreamFrame returns. On send,
// the packet creator supplies a length and the stream supplies the bytes.
type streamFrame struct {
	fin        bool
	dataLength uint16
	streamID   uint32
	dataBuffer []byte
	offset     uint64
}

// NewStreamFrame borrows data for synchronous delivery to OnStreamFrame.
func NewStreamFrame(streamID uint32, fin bool, offset uint64, data []byte) streamFrame {
	return newStreamFrame(streamID, fin, offset, data, uint16(len(data)))
}

func newStreamFrame(streamID uint32, fin bool, offset uint64, data []byte, dataLength uint16) streamFrame {
	return streamFrame{fin: fin, dataLength: dataLength, streamID: streamID, dataBuffer: data, offset: offset}
}
