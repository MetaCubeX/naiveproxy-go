// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"errors"
	"fmt"
	"io"
	"sync"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

type readState uint8

const (
	readStateDoRead readState = iota
	readStateDoReadComplete
)

// An idle TLS connection releases its 8 KiB read buffer while waiting for
// readiness, as SpdySession::DoRead clears read_buffer_ on ERR_IO_PENDING.
var readBuffers = sync.Pool{New: func() any { return new([readBufferSize]byte) }}

func (s *Session) pumpReadLoop(expectedReadState readState, result int, err error) {
	chromium.Check(!s.inIOLoop, "SpdySession.pumpReadLoop re-entered during I/O")
	s.waitingForRead = false
	if s.availabilityState == draining {
		return
	}
	s.doReadLoop(expectedReadState, result, err)
}

func (s *Session) doReadLoop(expectedReadState readState, result int, err error) {
	chromium.Check(!s.inIOLoop, "unexpected SpdySession read callback")
	chromium.Check(s.readState == expectedReadState, "unexpected SpdySession read callback")
	s.inIOLoop = true
	defer func() { s.inIOLoop = false }()

	bytesReadWithoutYielding := 0
	yieldAfterTime := s.timeFunc().Add(YieldAfterDuration)
	for {
		switch s.readState {
		case readStateDoRead:
			if err != nil {
				s.completeSocketRead(0, err)
				return
			}
			result, err = s.doRead()
		case readStateDoReadComplete:
			if result > 0 {
				bytesReadWithoutYielding += result
			}
			s.completeSocketRead(result, err)
			readBuffers.Put(s.readBuffer)
			s.readBuffer = nil
			result, err = 0, nil
		default:
			panic("invalid SpdySession read state")
		}
		if s.availabilityState == draining {
			return
		}
		if err == base.ERR_IO_PENDING {
			return
		}
		if s.readState == readStateDoRead &&
			(bytesReadWithoutYielding > YieldAfterBytesRead || s.timeFunc().After(yieldAfterTime)) {
			s.runner.PostTask(func() { s.pumpReadLoop(readStateDoRead, 0, nil) })
			return
		}
	}
}

func (s *Session) doRead() (int, error) {
	chromium.Check(s.inIOLoop, "SpdySession.doRead outside I/O loop")
	chromium.Check(s.conn != nil, "SpdySession read without socket")
	s.readState = readStateDoReadComplete
	s.readBuffer = readBuffers.Get().(*[readBufferSize]byte)
	n, err := s.conn.ReadIfReady(s.readBuffer[:], func(err error) { s.pumpReadLoop(readStateDoRead, 0, err) })
	if err == base.ERR_IO_PENDING {
		readBuffers.Put(s.readBuffer)
		s.readBuffer = nil
		s.readState = readStateDoRead
		s.waitingForRead = true
		return 0, base.ERR_IO_PENDING
	}
	if err == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
		return s.conn.ReadAsync(s.readBuffer[:], func(n int, err error) {
			s.pumpReadLoop(readStateDoReadComplete, n, err)
		})
	}
	return n, err
}

// A Go socket can return both complete frames and a terminal error. Present
// each result to DoReadComplete in order, as two socket completions.
func (s *Session) completeSocketRead(n int, err error) {
	if s.availabilityState == draining {
		return
	}
	if n < 0 || n > readBufferSize {
		s.abort(io.ErrUnexpectedEOF)
		return
	}
	if n > 0 || err == nil {
		s.doReadComplete(n)
	}
	if err == nil || s.availabilityState == draining {
		return
	}
	var code base.NetError
	if errors.Is(err, io.EOF) {
		s.doReadComplete(0)
	} else if errors.As(err, &code) && code < 0 {
		s.doReadComplete(int(code))
	} else {
		s.abort(err)
	}
}

func (s *Session) doReadComplete(result int) {
	chromium.Check(s.inIOLoop, "SpdySession.doReadComplete outside I/O loop")
	if result == 0 {
		s.doDrainSession(base.ERR_CONNECTION_CLOSED, "Connection closed")
		return
	}
	if result < 0 {
		s.doDrainSession(base.NetError(result), fmt.Sprintf("Error %d reading from socket.", -result))
		return
	}

	chromium.Check(result <= readBufferSize, "SpdySession read exceeds buffer")
	s.lastReadTime = s.timeFunc()
	availableData := s.readBuffer[:result]
	for len(availableData) > 0 {
		bytesProcessed := s.bufferedSpdyFramer.ProcessInput(availableData)
		if bytesProcessed <= 0 || bytesProcessed > len(availableData) {
			s.doDrainSession(base.ERR_HTTP2_PROTOCOL_ERROR, "HTTP2 framer made no progress.")
			return
		}
		availableData = availableData[bytesProcessed:]
		if s.availabilityState == draining {
			return
		}
	}
	s.readState = readStateDoRead
}

type writeState uint8

const (
	writeStateIdle writeState = iota
	writeStateDoWrite
	writeStateDoWriteComplete
)

func (s *Session) pumpWriteLoop(expectedWriteState writeState, result int, err error) {
	chromium.Check(!s.inIOLoop, "SpdySession.pumpWriteLoop re-entered during I/O")
	if s.transportClosed {
		return
	}
	s.doWriteLoop(expectedWriteState, result, err)
	if s.availabilityState == draining && s.inFlightWrite == nil && s.writeQueue.isEmpty() {
		s.closeTransport()
	}
}

func (s *Session) maybePostWriteLoop() {
	if s.writeState == writeStateIdle {
		chromium.Check(s.inFlightWrite == nil, "idle SpdySession has a pending write")
		s.writeState = writeStateDoWrite
		s.runner.PostTask(func() { s.pumpWriteLoop(writeStateDoWrite, 0, nil) })
	}
}

func (s *Session) doWriteLoop(expectedWriteState writeState, result int, err error) {
	chromium.Check(!s.inIOLoop, "unexpected SpdySession write callback")
	chromium.Check(s.writeState == expectedWriteState, "unexpected SpdySession write callback")
	s.inIOLoop = true
	defer func() { s.inIOLoop = false }()

	for {
		switch s.writeState {
		case writeStateDoWrite:
			result, err = s.doWrite()
		case writeStateDoWriteComplete:
			s.completeSocketWrite(result, err)
		default:
			panic("invalid SpdySession write state")
		}
		if s.writeState == writeStateIdle {
			return
		}
		if err == base.ERR_IO_PENDING {
			return
		}
	}
}

func (s *Session) doWrite() (int, error) {
	chromium.Check(s.inIOLoop, "SpdySession.doWrite outside I/O loop")
	if s.inFlightWrite == nil {
		pending, ok := s.writeQueue.dequeue()
		if !ok {
			s.writeState = writeStateIdle
			return 0, base.ERR_IO_PENDING
		}

		stream := pending.stream
		if stream != nil {
			chromium.Check(!stream.isClosed(), "queued write for a closed SpdyStream")
		}
		// Allocate the ID only after priority ordering has selected HEADERS.
		if pending.frameType == decoder.Headers {
			chromium.Check(stream != nil, "HEADERS without a SpdyStream")
			chromium.Check(stream.streamID == 0, "HEADERS stream already active")
			ownedStream := s.activateCreatedStream(stream)
			s.insertActivatedStream(ownedStream)
			if s.streamHiWaterMark > lastStreamID {
				chromium.Check(stream.streamID == lastStreamID, "incorrect last SpdyStream ID")
				s.makeUnavailable(base.ERR_HTTP2_PROTOCOL_ERROR)
				s.startGoingAway(lastStreamID, base.ERR_HTTP2_PROTOCOL_ERROR)
			}
		}
		s.inFlightWrite = pending.frameProducer.ProduceBuffer()
		s.inFlightWriteFrameType = pending.frameType
		s.inFlightWriteFrameSize = s.inFlightWrite.GetRemainingSize()
		s.inFlightWriteStream = stream
	}
	s.writeState = writeStateDoWriteComplete
	writeIOBuffer := s.inFlightWrite.GetIOBufferForRemainingData()
	return s.conn.WriteAsync(writeIOBuffer, func(n int, err error) {
		s.pumpWriteLoop(writeStateDoWriteComplete, n, err)
	})
}

// A Go Write can complete a frame and report an error together. Present
// the accepted prefix first, just as completeSocketRead does for reads.
func (s *Session) completeSocketWrite(n int, err error) {
	if n < 0 || n > s.inFlightWrite.GetRemainingSize() || n == 0 && err == nil {
		n, err = 0, io.ErrShortWrite
	}
	if n > 0 || err == nil {
		s.doWriteComplete(n)
	}
	if err == nil {
		return
	}
	var code base.NetError
	if errors.As(err, &code) && code < 0 {
		s.doWriteComplete(int(code))
		return
	}
	s.discardInFlightWrite()
	s.abort(err)
}

// Both a Chromium net error and a host socket error release the pending
// buffer and resume the write loop before draining the session.
func (s *Session) discardInFlightWrite() {
	if s.inFlightWrite != nil {
		s.inFlightWrite.Discard()
	}
	s.inFlightWrite = nil
	s.inFlightWriteFrameType = decoder.Data
	s.inFlightWriteFrameSize = 0
	s.inFlightWriteStream = nil
	s.writeState = writeStateDoWrite
}

func (s *Session) doWriteComplete(result int) {
	chromium.Check(s.inIOLoop, "SpdySession.doWriteComplete outside I/O loop")
	if result < 0 {
		s.discardInFlightWrite()
		s.doDrainSession(base.NetError(result), "Write error")
		return
	}

	if result > 0 {
		s.inFlightWrite.Consume(result)
		if s.inFlightWrite.GetRemainingSize() == 0 {
			if stream := s.inFlightWriteStream; stream != nil {
				stream.onFrameWriteComplete(s.inFlightWriteFrameType, s.inFlightWriteFrameSize)
			}
			s.inFlightWrite = nil
			s.inFlightWriteFrameType = decoder.Data
			s.inFlightWriteFrameSize = 0
			s.inFlightWriteStream = nil
		}
	}

	s.writeState = writeStateDoWrite
}

// No more streams may be created. Bound teardown if
// the peer stops reading before the last queued write completes.
func (s *Session) onDrain() {
	s.checkPingStatusTimer.CancelTask()
	s.checkPingStatusTimer = nil
	s.streamSendUnstallQueue = sendStallQueues{}
	s.pendingCreateStreamQueues = streamQueues{}
	if s.waitingForRead {
		s.waitingForRead = false
		_ = s.conn.CancelReadIfReady()
	}
	if s.pool != nil {
		s.drainTimer = s.runner.PostCancelableDelayedTask(s.closeTransport, hungInterval)
	}
}

func (s *Session) abort(err error) {
	s.doDrainSession(err, "")
	s.writeQueue.clear()
}

// Detach the TLS socket while still on the network sequence. Only the
// underlying host Close may block behind another proxy.
func (s *Session) closeTransport() {
	if s.transportClosed {
		return
	}
	s.transportClosed = true
	s.drainTimer.CancelTask()
	if s.pool != nil {
		s.pool.removeUnavailableSession(s)
	}
	_ = s.conn.Close()
}
