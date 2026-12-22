// The application replaces NaiveConnection's accepted SOCKS socket. Keep
// its byte stream separate from NaivePaddingSocket and the proxy transport.

package naive

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// One bounded application-to-proxy queue. Pull takes all bytes currently
// available up to kBufferSize. Subsequent writes may accumulate during Push.
// There is no flush delay and the producer's slice is never retained.
type relayBuffer [maxBufferSize]byte

var relayBuffers = sync.Pool{New: func() any { return new(relayBuffer) }}

func recycleBuffer(buf *relayBuffer) {
	// A future Read may be issued against an unrelated caller's transport.
	*buf = relayBuffer{}
	relayBuffers.Put(buf)
}

type clientSocket struct {
	mu                          sync.Mutex
	changed                     sync.Cond
	writeMu                     sync.Mutex
	readDeadline, writeDeadline time.Time

	onPull, onPush        func()
	in                    []byte // a pending server-to-application Push
	out                   *relayBuffer
	size                  int
	writing               bool // a Pull has handed bytes to the server
	finRequested, finSent bool
	finErr                error
	err                   error // terminal error, including EOF from the proxy
}

func newClientSocket() *clientSocket {
	s := new(clientSocket)
	s.changed.L = &s.mu
	return s
}

func (s *clientSocket) disconnect(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.err = err
	s.onPull, s.onPush = nil, nil
	s.in = nil
	s.discardOutput()
	s.changed.Broadcast()
}

// Stop accepting uploads while the application drains the response.
// If Close already handed shutdown to this writer, it must finish it.
func (s *clientSocket) stopWriting(err error) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return false
	}
	// Publish the failed FIN and drop queued output in one transition.
	// CloseWrite must see the result even if Close runs immediately after.
	s.finRequested, s.finSent, s.finErr = true, true, err
	s.writing = false
	s.discardOutput()
	s.changed.Broadcast()
	return true
}

func (s *clientSocket) discardOutput() {
	if s.out != nil {
		recycleBuffer(s.out)
		s.out = nil
		s.size = 0
	}
}

func (s *clientSocket) wake() {
	s.mu.Lock()
	s.changed.Broadcast()
	s.mu.Unlock()
}

// Deadlines apply to the application side of the local socket. They do
// not abort an in-flight TLS record or interfere with another stream.
func (s *clientSocket) wait(deadline time.Time) {
	if !deadline.IsZero() {
		timer := time.AfterFunc(time.Until(deadline), s.wake)
		defer timer.Stop()
	}
	s.changed.Wait()
}

func (s *clientSocket) SetDeadline(t time.Time) error {
	return s.setDeadline(t, true, true)
}

func (s *clientSocket) SetReadDeadline(t time.Time) error {
	return s.setDeadline(t, true, false)
}

func (s *clientSocket) SetWriteDeadline(t time.Time) error {
	return s.setDeadline(t, false, true)
}

func (s *clientSocket) setDeadline(t time.Time, read, write bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return net.ErrClosed
	}
	if read {
		s.readDeadline = t
	}
	if write {
		s.writeDeadline = t
	}
	s.changed.Broadcast()
	return nil
}

func (s *clientSocket) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for {
		if s.err != nil {
			return 0, s.err
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			return 0, os.ErrDeadlineExceeded
		}
		if len(s.in) > 0 {
			n := copy(b, s.in)
			s.in = s.in[n:]
			if len(s.in) == 0 {
				s.in = nil
				if resume := s.onPush; resume != nil {
					s.onPush = nil
					resume()
				}
			}
			return n, nil
		}
		s.wait(s.readDeadline)
	}
}

// A short application read keeps the current block and its flow-control
// credit pending. Only the last byte schedules the next upstream Pull.
func (s *clientSocket) push(b []byte, resume func()) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return 0, s.err
	}
	s.in = b
	s.onPush = resume
	s.changed.Broadcast()
	return 0, base.ERR_IO_PENDING
}

func (s *clientSocket) notifyPull() {
	if resume := s.onPull; resume != nil {
		s.onPull = nil
		resume()
	}
}

func (s *clientSocket) writeError() error {
	if s.err == io.EOF || s.err == nil && s.finRequested {
		return net.ErrClosed
	}
	return s.err
}

func (s *clientSocket) Write(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for n < len(b) {
		if err := s.writeError(); err != nil {
			return n, err
		}
		if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			return n, os.ErrDeadlineExceeded
		}
		if s.size == maxBufferSize {
			s.wait(s.writeDeadline)
			continue
		}
		if s.out == nil {
			s.out = relayBuffers.Get().(*relayBuffer)
		}
		k := copy(s.out[s.size:], b[n:])
		s.size += k
		n += k
		s.notifyPull()
	}
	return n, nil
}

// pull transfers the entire buffer to the server-facing Push. Once the
// local side half-closes, drain all accepted bytes before sending the FIN.
func (s *clientSocket) pull(resume func()) (*relayBuffer, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.writing = false
	if s.out == nil && !s.finRequested && s.err == nil {
		s.onPull = resume
		return nil, 0, base.ERR_IO_PENDING
	}
	if s.out == nil {
		return nil, 0, s.err
	}
	buf, n := s.out, s.size
	s.writing = true
	s.out, s.size = nil, 0
	s.changed.Broadcast()
	return buf, n, nil
}

func (s *clientSocket) finishWrite(err error) {
	s.mu.Lock()
	s.finSent, s.finErr = true, err
	s.changed.Broadcast()
	s.mu.Unlock()
}

// Close the application endpoint immediately. As with a local TCP socket,
// bytes accepted before Close still reach the relay. The proxy owner and
// idle cleanup can always abort an outstanding transport write.
func (s *clientSocket) closeLocal() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err == nil {
		s.err = net.ErrClosed
		s.onPush = nil
		s.in = nil
		s.changed.Broadcast()
	}
	return s.writing || s.out != nil
}

func (s *clientSocket) CloseWrite() error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil && !s.finRequested {
		return s.writeError()
	}
	s.finRequested = true
	s.notifyPull()
	for !s.finSent {
		if s.err != nil {
			return s.writeError()
		}
		if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
			return os.ErrDeadlineExceeded
		}
		s.wait(s.writeDeadline)
	}
	return s.finErr
}
