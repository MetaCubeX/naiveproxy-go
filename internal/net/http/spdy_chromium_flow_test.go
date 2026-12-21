package http

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/spdy"
	wire "github.com/metacubex/naiveproxy-go/internal/quiche/http2"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
)

// F drives the pinned SpdySession, SpdyStream and SpdyWriteQueue in
// internal/quiche/http2/testdata/spdy_flow.h. Record a complete snapshot
// after every operation, including IDs left in the stall queues.
type flowBuffer struct{ bytes.Buffer }

func (b *flowBuffer) u32(v int) {
	var a [4]byte
	binary.LittleEndian.PutUint32(a[:], uint32(v))
	b.Write(a[:])
}
func (b *flowBuffer) flag(v bool) {
	if v {
		b.WriteByte(1)
	} else {
		b.WriteByte(0)
	}
}
func (b *flowBuffer) data(p []byte) {
	b.u32(len(p))
	b.Write(p)
}
func (b *flowBuffer) state(s *spdySession) {
	b.u32(s.sessionSendWindowSize)
	for _, st := range s.activeInOrder() {
		b.u32(st.sendWindowSize)
		b.flag(st.sendStalledByFlowControl)
		b.flag(st.IsLocallyClosed())
		if st.pendingSendData == nil {
			b.u32(-1)
		} else {
			b.u32(st.pendingSendData.BytesRemaining())
		}
	}
	for i := range s.streamSendUnstallQueue {
		q := &s.streamSendUnstallQueue[i]
		b.u32(q.Size())
		for j := 0; j < q.Size(); j++ {
			b.WriteByte(byte(q.At(j)))
		}
	}
}

type flowStep struct {
	op    byte
	id    uint32
	value int
	fin   bool
}

func TestChromiumSpdySendFlow(t *testing.T) {
	var in, out flowBuffer
	var offsets []int
	prng := rand.New(rand.NewSource(36725))
	run := func(window, initial int, priorities []base.RequestPriority, steps []flowStep) {
		t.Helper()
		var f wire.Framer
		s := &spdySession{conn: &synchronousFrameSocket{}, sessionSendWindowSize: window, streamInitialSendWindowSize: initial,
			activeStreams: make(map[uint32]*spdyStream), pingInFlight: true, timeFunc: time.Now}
		s.pool = &spdySessionPool{}
		s.runner = newManualRunner()
		s.bufferedSpdyFramer = spdy.NewBufferedFramer(1<<18, time.Now)
		s.bufferedSpdyFramer.SetVisitor(s)
		in.WriteByte('F')
		in.WriteByte(byte(len(priorities)))
		in.u32(window)
		in.u32(initial)
		for i, p := range priorities {
			in.WriteByte(byte(p))
			st := newSpdyStream(s, p, initial, streamMaxRecvWindowSize)
			bindTestStream(st)
			st.streamID = uint32(2*i + 1)
			st.ioState = stateOpen
			s.activeStreams[st.streamID] = st
		}
		in.u32(len(steps))
		for _, step := range steps {
			offsets = append(offsets, out.Len())
			in.WriteByte(step.op)
			in.WriteByte(byte(step.id))
			switch step.op {
			case 'W':
				buf := make([]byte, step.value)
				_, _ = prng.Read(buf)
				in.flag(step.fin)
				in.data(buf)
				st := s.activeStreams[step.id]
				status := spdy.MoreDataToSend
				if step.fin {
					status = spdy.NoMoreDataToSend
				}
				st.SendData(buf, status)
			case 'I':
				in.u32(step.value)
				s.readTestFrames(f.SerializeWindowUpdate(wire.NewWindowUpdateIR(step.id, int32(step.value))))
			case 'S':
				in.u32(step.value)
				s.handleSetting(decoder.InitialWindowSize, uint32(step.value))
			case 'C':
				s.closeActiveStream(step.id, nil)
			case 'D':
				w, ok := s.writeQueue.dequeue()
				if !ok {
					out.data(nil)
				} else {
					buffer := w.frameProducer.ProduceBuffer()
					frame := buffer.GetRemaining()
					out.data(frame)
					buffer.Consume(len(frame))
					w.stream.onFrameWriteComplete(w.frameType, len(frame))
				}
			}
			out.state(s)
		}
		for _, st := range s.activeStreams {
			if st.pendingSendData != nil {
				t.Fatalf("stream %d not drained at operation %d", st.streamID, len(offsets))
			}
		}
	}

	// A direct update can resume the first stream while its old ID is
	// still in the session queue. That ID is visible if the stream stalls
	// again before the next connection-level update.
	run(1, 0, []base.RequestPriority{base.Low, base.Low}, []flowStep{
		{'W', 1, 2, false}, {'W', 3, 1, false}, {'I', 1, 1, false}, {op: 'D'},
		{'I', 3, 1, false}, {'I', 1, 1, false}, {'I', 0, 1, false}, {op: 'D'},
		{'I', 0, 1, false}, {op: 'D'},
	})
	sizes := []int{0, 1, 3, 123, 8192, 16374, 16375, 16376, 32768, 65536}
	for i := 0; i < 100; i++ {
		window, initial := sizes[i/10], sizes[i%10]
		priority := make([]base.RequestPriority, 1+prng.Intn(6))
		var steps []flowStep
		for _, j := range prng.Perm(len(priority)) {
			priority[j] = base.RequestPriority(prng.Intn(6))
			size := sizes[prng.Intn(len(sizes))]
			steps = append(steps, flowStep{'W', uint32(2*j + 1), size, size == 0 || prng.Intn(2) == 0})
		}
		var removed uint32
		for j := 0; j < 24; j++ {
			id := uint32(2*prng.Intn(len(priority)) + 1)
			if id == removed {
				id = 0
			}
			size := sizes[1+prng.Intn(len(sizes)-1)]
			switch prng.Intn(8) {
			case 0:
				steps = append(steps, flowStep{'S', 0, sizes[prng.Intn(len(sizes))], false})
			case 1, 2:
				steps = append(steps, flowStep{'I', id, size, false})
			case 3:
				steps = append(steps, flowStep{'I', 0, size, false})
			case 4:
				if removed == 0 {
					steps = append(steps, flowStep{op: 'C', id: id})
					removed = id
				}
			default:
				steps = append(steps, flowStep{op: 'D'})
			}
		}
		steps = append(steps, flowStep{'S', 0, 1 << 20, false}, flowStep{'I', 0, 1 << 20, false})
		for j := 0; j < 5*len(priority); j++ {
			steps = append(steps, flowStep{op: 'D'})
		}
		run(window, initial, priority, steps)
	}
	if path := os.Getenv("QUICHE_SPDY_REFERENCE"); path != "" {
		cmd := exec.Command(path)
		cmd.Stdin = &in
		cmd.Stderr = os.Stderr
		want, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		got := out.Bytes()
		if !bytes.Equal(got, want) {
			pos, step := 0, 0
			for pos < len(got) && pos < len(want) && got[pos] == want[pos] {
				pos++
			}
			for step+1 < len(offsets) && offsets[step+1] <= pos {
				step++
			}
			t.Fatalf("difference at operation %d of %d, offset %d, Go %.48x C++ %.48x", step, len(offsets), pos-offsets[step], got[pos:], want[pos:])
		}
		t.Logf("%d operations (%d output bytes) matched pinned C++ implementation", len(offsets), len(got))
	}
	const expected = "a297ca2d566c0149179ac4c8e288dd1f45875cd785a82d9a2a6700d1b7cf8323"
	if digest := fmt.Sprintf("%x", sha256.Sum256(out.Bytes())); digest != expected {
		t.Fatalf("digest %s, want %s", digest, expected)
	}
}
