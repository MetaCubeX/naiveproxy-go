// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by BSD-style licenses in LICENSE and licenses/quiche.txt.
// Go virtual method bindings for quiche/quic/core/quic_stream.cc,
// quiche/quic/core/http/quic_spdy_stream.cc and net/quic/quic_chromium_client_stream.cc
// in NaiveProxy v154.0.8037.49-5.

package core

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/qpack"
)

// ClientStream supplies the virtual methods of the HTTP/3 request stream.
// A GOAWAY may detach its handle while the stream still decodes peer data.
type ClientStream interface {
	streamFrameHandler
	OnInitialHeadersComplete(frameLen uint64, headerList qpack.QuicHeaderList)
	OnTrailingHeadersComplete(frameLen uint64, headerList qpack.QuicHeaderList)
	OnBodyAvailable()
	onDatagramReceived(*common.DataReader)
	OnError(error)
	MaybeSendPriorityUpdateFrame()
}

func (st *Stream) SetClientStream(stream ClientStream) {
	st.sequencer.stream = stream
}

// ClientStream is the Chromium request stream, when one is attached.
// A transport stream may outlive its handle after GOAWAY.
func (st *Stream) ClientStream() ClientStream {
	client, _ := st.sequencer.stream.(ClientStream)
	return client
}
