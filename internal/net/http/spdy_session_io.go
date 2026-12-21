// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http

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

func (s *spdySession) pumpReadLoop(expectedReadState readState, result int, err error) {
	chromium.Check(!s.inIOLoop, "SpdySession.pumpReadLoop re-entered during I/O")
	s.waitingForRead = false
	if s.availabilityState == draining {
		return
	}
	s.doReadLoop(expectedReadState, result, err)
}

func (s *spdySession) doReadLoop(expectedReadState readState, result int, err error) error {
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
				return s.doReadComplete(0, err)
			}
			result, err = s.doRead()
		case readStateDoReadComplete:
			if result > 0 {
				bytesReadWithoutYielding += result
			}
			// A Go read may deliver a final frame with the terminal error.
			if result > 0 && err != nil {
				if rv := s.doReadComplete(result, nil); rv != nil {
					return rv
				}
				result = 0
			}
			err = s.doReadComplete(result, err)
		default:
			panic("invalid SpdySession read state")
		}
		if s.availabilityState == draining {
			break
		}
		if err == base.ERR_IO_PENDING {
			break
		}
		if s.readState == readStateDoRead &&
			(bytesReadWithoutYielding > YieldAfterBytesRead || s.timeFunc().After(yieldAfterTime)) {
			s.runner.PostTask(func() { s.pumpReadLoop(readStateDoRead, 0, nil) })
			err = base.ERR_IO_PENDING
			break
		}
	}
	return err
}

func (s *spdySession) doRead() (int, error) {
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

func (s *spdySession) doReadComplete(result int, err error) error {
	chromium.Check(s.inIOLoop, "SpdySession.doReadComplete outside I/O loop")
	if s.readBuffer != nil {
		defer func() {
			readBuffers.Put(s.readBuffer)
			s.readBuffer = nil
		}()
	}
	if result == 0 && (err == nil || errors.Is(err, io.EOF)) {
		s.doDrainSession(base.ERR_CONNECTION_CLOSED, "Connection closed")
		return base.ERR_CONNECTION_CLOSED
	}
	if result < 0 || result > readBufferSize {
		err = io.ErrUnexpectedEOF
	}
	if err != nil {
		var code base.NetError
		if errors.As(err, &code) && code < 0 {
			s.doDrainSession(code, fmt.Sprintf("Error %d reading from socket.", -code))
			return code
		}
		s.abort(err)
		return err
	}

	s.lastReadTime = s.timeFunc()
	availableData := s.readBuffer[:result]
	for len(availableData) > 0 {
		bytesProcessed := s.bufferedSpdyFramer.ProcessInput(availableData)
		if bytesProcessed <= 0 || bytesProcessed > len(availableData) {
			s.doDrainSession(base.ERR_HTTP2_PROTOCOL_ERROR, "HTTP2 framer made no progress.")
			return base.ERR_HTTP2_PROTOCOL_ERROR
		}
		availableData = availableData[bytesProcessed:]
		if s.availabilityState == draining {
			return base.ERR_CONNECTION_CLOSED
		}
	}
	s.readState = readStateDoRead
	return nil
}

type writeState uint8

const (
	writeStateIdle writeState = iota
	writeStateDoWrite
	writeStateDoWriteComplete
)

func (s *spdySession) pumpWriteLoop(expectedWriteState writeState, result int, err error) {
	chromium.Check(!s.inIOLoop, "SpdySession.pumpWriteLoop re-entered during I/O")
	if s.transportClosed {
		return
	}
	s.doWriteLoop(expectedWriteState, result, err)
	if s.availabilityState == draining && s.inFlightWrite == nil && s.writeQueue.isEmpty() {
		s.pool.removeUnavailableSession(s)
	}
}

func (s *spdySession) maybePostWriteLoop() {
	if s.writeState == writeStateIdle {
		chromium.Check(s.inFlightWrite == nil, "idle SpdySession has a pending write")
		s.writeState = writeStateDoWrite
		s.runner.PostTask(func() { s.pumpWriteLoop(writeStateDoWrite, 0, nil) })
	}
}

func (s *spdySession) doWriteLoop(expectedWriteState writeState, result int, err error) error {
	chromium.Check(!s.inIOLoop, "unexpected SpdySession write callback")
	chromium.Check(s.writeState == expectedWriteState, "unexpected SpdySession write callback")
	s.inIOLoop = true
	defer func() { s.inIOLoop = false }()

	for {
		switch s.writeState {
		case writeStateDoWrite:
			result, err = s.doWrite()
		case writeStateDoWriteComplete:
			// Account for the accepted prefix before discarding the rest.
			if result < 0 || result > s.inFlightWrite.GetRemainingSize() || result == 0 && err == nil {
				result, err = 0, io.ErrShortWrite
			}
			if result > 0 && err != nil {
				s.doWriteComplete(result, nil)
				result = 0
			}
			err = s.doWriteComplete(result, err)
		default:
			panic("invalid SpdySession write state")
		}
		if s.writeState == writeStateIdle {
			break
		}
		if err == base.ERR_IO_PENDING {
			break
		}
	}
	return err
}

func (s *spdySession) doWrite() (int, error) {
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

func (s *spdySession) doWriteComplete(result int, err error) error {
	chromium.Check(s.inIOLoop, "SpdySession.doWriteComplete outside I/O loop")
	if err != nil {
		if s.inFlightWrite != nil {
			s.inFlightWrite.Discard()
		}
		s.inFlightWrite = nil
		s.inFlightWriteFrameType = decoder.Data
		s.inFlightWriteFrameSize = 0
		s.inFlightWriteStream = nil
		s.writeState = writeStateDoWrite
		var code base.NetError
		if errors.As(err, &code) && code < 0 {
			s.doDrainSession(code, "Write error")
		} else {
			s.abort(err)
		}
		return nil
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
	return nil
}

// No more streams may be created. Bound teardown if
// the peer stops reading before the last queued write completes.
func (s *spdySession) onDrain() {
	s.checkPingStatusTimer.CancelTask()
	s.checkPingStatusTimer = nil
	s.streamSendUnstallQueue = sendStallQueues{}
	s.pendingCreateStreamQueues = streamQueues{}
	if s.waitingForRead {
		s.waitingForRead = false
		_ = s.conn.CancelReadIfReady()
	}
	s.drainTimer = s.runner.PostCancelableDelayedTask(func() { s.pool.removeUnavailableSession(s) }, hungInterval)
}

func (s *spdySession) abort(err error) {
	s.doDrainSession(err, "")
	s.writeQueue.clear()
}

// Detach the TLS socket while still on the network sequence. Only the
// underlying host Close may block behind another proxy.
func (s *spdySession) destroy() {
	if s.transportClosed {
		return
	}
	s.transportClosed = true
	s.drainTimer.CancelTask()
	_ = s.conn.Close()
}
