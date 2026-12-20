// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/spdy/spdy_session.cc in NaiveProxy v154.0.8037.49-5.

package http2

import (
	"errors"
	"fmt"
	"io"
	"runtime"
	"sync"
	"time"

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

// PostTask queues one callback on the session sequence. The two blocking
// Go pumps dispatch callbacks when the corresponding I/O loop yields.
func (s *Session) postTask(task func()) {
	if s.inReadCallback {
		s.postedReadTasks = append(s.postedReadTasks, task)
	} else {
		s.postedWriteTasks = append(s.postedWriteTasks, task)
	}
}

func (s *Session) runPostedReadTasks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	// A PumpWriteLoop posted during this batch selects its frame before
	// later callbacks can enqueue higher-priority HEADERS or END_STREAM.
	writePending := s.writeState == writeStateDoWrite
	for i, task := range s.postedReadTasks {
		s.postedReadTasks[i] = nil
		if writePending && i >= s.writeTaskIndex {
			s.postedWriteTasks = append(s.postedWriteTasks, task)
		} else {
			task()
		}
	}
	s.postedReadTasks = s.postedReadTasks[:0]
	s.writeTaskIndex = 0
	if writePending {
		s.writeReady.Signal()
	}
}

// A posted task can run once the write loop yields to its socket or
// reaches idle. In particular, it cannot interrupt HEADERS activation.
func (s *Session) runPostedWriteTasks() {
	// A callback can append more work. Run it after all earlier callbacks.
	for i := 0; i < len(s.postedWriteTasks); i++ {
		task := s.postedWriteTasks[i]
		s.postedWriteTasks[i] = nil
		task()
	}
	s.postedWriteTasks = s.postedWriteTasks[:0]
}

func (s *Session) pumpReadLoop() {
	defer func() {
		// ProcessInput can cause a drain. Release HPACK state only after the
		// decoder has unwound. All remaining session writes are serialized.
		s.mu.Lock()
		s.bufferedSpdyFramer = nil
		s.postedReadTasks = nil
		s.mu.Unlock()
	}()
	ready := make(chan error, 1)
	notify := func(err error) { ready <- err }
	for {
		select {
		case <-s.done:
			return
		default:
		}
		pending := s.doReadLoop(notify)
		s.runPostedReadTasks()
		if !pending {
			runtime.Gosched()
			continue
		}
		select {
		case <-s.done:
			_ = s.conn.CancelReadIfReady()
			return
		case err := <-ready:
			if err != nil {
				s.mu.Lock()
				s.completeSocketRead(0, err)
				s.mu.Unlock()
				return
			}
		}
	}
}

// Return true only when ReadIfReady has installed a one-shot callback.
// Both the byte and time budgets restart at each PumpReadLoop dispatch.
func (s *Session) doReadLoop(notify func(error)) bool {
	var result int
	var err error
	bytesReadWithoutYielding := 0
	yieldAfterTime := s.timeFunc().Add(YieldAfterDuration)
	for {
		switch s.readState {
		case readStateDoRead:
			result, err = s.doRead(notify)
		case readStateDoReadComplete:
			if result > 0 {
				bytesReadWithoutYielding += result
			}
			s.mu.Lock()
			s.completeSocketRead(result, err)
			finished := s.availabilityState == draining
			s.mu.Unlock()
			readBuffers.Put(s.readBuffer)
			s.readBuffer = nil
			if finished {
				return false
			}
		}
		if err == base.ERR_IO_PENDING && s.readState == readStateDoRead {
			return true
		}
		if s.readState == readStateDoRead &&
			(bytesReadWithoutYielding > YieldAfterBytesRead || s.timeFunc().After(yieldAfterTime)) {
			return false
		}
	}
}

func (s *Session) doRead(notify func(error)) (int, error) {
	s.readState = readStateDoReadComplete
	s.readBuffer = readBuffers.Get().(*[readBufferSize]byte)
	rv, err := s.conn.ReadIfReady(s.readBuffer[:], notify)
	if err == base.ERR_IO_PENDING {
		readBuffers.Put(s.readBuffer)
		s.readBuffer = nil
		s.readState = readStateDoRead
		return 0, base.ERR_IO_PENDING
	}
	if err == base.ERR_READ_IF_READY_NOT_IMPLEMENTED {
		// Dispatch posted callbacks before blocking this goroutine.
		s.runPostedReadTasks()
		return s.conn.Read(s.readBuffer[:])
	}
	return rv, err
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

	s.inReadCallback = true
	defer func() { s.inReadCallback = false }()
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

// InitializeInternal posts PumpReadLoop after SendInitialData posts
// PumpWriteLoop. Only the write goroutine consumes this first read task.
func (s *Session) startReadLoop() {
	if s.initialWriter != nil {
		s.initialWriter = nil
		go s.pumpReadLoop()
	}
}

func (s *Session) pumpWriteLoop() {
	defer s.closeTransport()
	if s.proxyConnectDone != nil {
		<-s.proxyConnectDone
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.proxyConnectDone = nil
	for {
		for s.writeState == writeStateIdle && s.availabilityState != draining {
			s.writeReady.Wait()
		}
		s.doWriteLoop()
		s.startReadLoop()
		s.runPostedWriteTasks()
		if s.availabilityState == draining && s.inFlightWrite == nil && s.writeQueue.isEmpty() {
			if s.pool != nil {
				s.pool.removeUnavailableSession(s)
			}
			return
		}
	}
}

func (s *Session) maybePostWriteLoop() {
	if s.writeState == writeStateIdle {
		s.writeState = writeStateDoWrite
		s.writeTaskIndex = len(s.postedReadTasks)
		// DoReadLoop can consume several ready buffers before it yields.
		if !s.inReadCallback {
			s.writeReady.Signal()
		}
	}
}

func (s *Session) doWriteLoop() {
	var result int
	var err error
	for s.writeState != writeStateIdle {
		switch s.writeState {
		case writeStateDoWrite:
			result, err = s.doWrite()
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
	// A Go Write can block indefinitely. The selected frame and its
	// stream ID are now fixed, so dispatch tasks before unlocking.
	s.runPostedWriteTasks()
	s.mu.Unlock()
	var result int
	var err error
	if c := s.initialWriter; c != nil {
		result, err = c.WriteWithPending(writeIOBuffer, s.startReadLoop)
	} else {
		result, err = s.conn.Write(writeIOBuffer)
	}
	s.mu.Lock()
	if result < 0 || result > len(writeIOBuffer) || (result == 0 && err == nil) {
		return 0, io.ErrShortWrite
	}
	return result, err
}

// A Go Write can complete a frame and report an error together. Present
// the accepted prefix first, just as completeSocketRead does for reads.
func (s *Session) completeSocketWrite(n int, err error) {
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
	if s.checkPingStatusTimer != nil {
		s.checkPingStatusTimer.Stop()
	}
	s.streamSendUnstallQueue = sendStallQueues{}
	s.pendingCreateStreamQueues = streamQueues{}
	close(s.done)
	s.drainTimer = time.AfterFunc(hungInterval, s.closeTransport)
}

func (s *Session) abort(err error) {
	s.doDrainSession(err, "")
	s.writeQueue.clear()
}

func (s *Session) closeTransport() {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		if s.drainTimer != nil {
			s.drainTimer.Stop()
		}
		s.mu.Unlock()
		s.conn.Close()
	})
}
