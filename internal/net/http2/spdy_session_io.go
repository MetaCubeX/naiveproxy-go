// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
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

// A posted task runs only after the current read, write or delegate returns.
// This includes tasks posted while another stream's socket operation is pending.
func (s *Session) postTask(task func()) {
	s.runner.PostTask(func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		task()
	})
}

func (s *Session) pumpReadLoop(n int, err error) {
	s.waitingForRead = false
	if s.availabilityState == draining {
		return
	}
	s.doReadLoop(n, err)
}

func (s *Session) doReadLoop(result int, err error) {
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
		}
		if s.availabilityState == draining || err == base.ERR_IO_PENDING {
			return
		}
		if s.readState == readStateDoRead &&
			(bytesReadWithoutYielding > YieldAfterBytesRead || s.timeFunc().After(yieldAfterTime)) {
			s.postTask(func() { s.pumpReadLoop(0, nil) })
			return
		}
	}
}

func (s *Session) doRead() (int, error) {
	s.readState = readStateDoReadComplete
	s.readBuffer = readBuffers.Get().(*[readBufferSize]byte)
	n, err := s.conn.ReadIfReady(s.readBuffer[:], s.onReadReady)
	if err == base.ERR_IO_PENDING {
		readBuffers.Put(s.readBuffer)
		s.readBuffer = nil
		s.readState = readStateDoRead
		s.waitingForRead = true
	}
	if err == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
		// A host stream may expose only blocking Read. The worker owns
		// the buffer until it returns the completion to this sequence.
		buf := s.readBuffer
		go func() {
			n, err := s.conn.Read(buf[:])
			s.postTask(func() { s.pumpReadLoop(n, err) })
		}()
		return 0, base.ERR_IO_PENDING
	}
	return n, err
}

// SSLClientSocketImpl has already returned to the network sequence.
// Resume on its callback stack, before other tasks posted by this flight.
func (s *Session) onReadReady(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pumpReadLoop(0, err)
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
	if result == 0 {
		s.doDrainSession(base.ERR_CONNECTION_CLOSED, "Connection closed")
		return
	}
	if result < 0 {
		s.doDrainSession(base.NetError(result), fmt.Sprintf("Error %d reading from socket.", -result))
		return
	}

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

func (s *Session) pumpWriteLoop(n int, err error) {
	if s.transportClosed {
		return
	}
	s.doWriteLoop(n, err)
	if s.availabilityState == draining && s.inFlightWrite == nil && s.writeQueue.isEmpty() {
		s.closeTransport()
	}
}

func (s *Session) maybePostWriteLoop() {
	if s.writeState == writeStateIdle {
		s.writeState = writeStateDoWrite
		s.postTask(func() { s.pumpWriteLoop(0, nil) })
	}
}

func (s *Session) doWriteLoop(result int, err error) {
	for s.writeState != writeStateIdle {
		switch s.writeState {
		case writeStateDoWrite:
			result, err = s.doWrite()
			if err == base.ERR_IO_PENDING {
				return
			}
		case writeStateDoWriteComplete:
			s.completeSocketWrite(result, err)
		}
	}
}

func (s *Session) doWrite() (int, error) {
	if s.inFlightWrite == nil {
		pending, ok := s.writeQueue.dequeue()
		if !ok {
			s.writeState = writeStateIdle
			return 0, nil
		}

		if pending.frameType == decoder.Headers {
			s.activateCreatedStream(pending.stream)
			s.insertActivatedStream(pending.stream)
			if s.streamHiWaterMark > lastStreamID {
				s.makeUnavailable(base.ERR_HTTP2_PROTOCOL_ERROR)
				s.startGoingAway(lastStreamID, base.ERR_HTTP2_PROTOCOL_ERROR)
			}
		}
		s.inFlightWrite = pending.frameProducer.ProduceBuffer()
		s.inFlightWriteFrameType = pending.frameType
		s.inFlightWriteFrameSize = s.inFlightWrite.GetRemainingSize()
		s.inFlightWriteStream = pending.stream
	}
	s.writeState = writeStateDoWriteComplete
	writeIOBuffer := s.inFlightWrite.GetIOBufferForRemainingData()
	if socket, ok := s.conn.(interface {
		WriteAsync([]byte, func(int, error)) (int, error)
	}); ok {
		return socket.WriteAsync(writeIOBuffer, s.onWriteComplete)
	}
	go func() {
		n, err := s.conn.Write(writeIOBuffer)
		s.postTask(func() { s.pumpWriteLoop(n, err) })
	}()
	return 0, base.ERR_IO_PENDING
}

func (s *Session) onWriteComplete(n int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pumpWriteLoop(n, err)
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

// No more streams may be created. Wake Go waiters and bound teardown if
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
	close(s.done)
	if s.pool != nil {
		s.drainTimer = s.pool.runner.PostCancelableDelayedTask(func() {
			s.mu.Lock()
			s.closeTransport()
			s.mu.Unlock()
		}, hungInterval)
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
		ssl.Disconnect(s.pool.runner, s.conn)
	} else {
		ssl.Disconnect(nil, s.conn)
	}
}
