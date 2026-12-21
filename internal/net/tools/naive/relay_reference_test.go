package naive

import (
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/http2"
	"github.com/metacubex/naiveproxy-go/internal/testutil/peer"
)

func projectRelay(input string) []string {
	s := []byte(input[1:])
	wire := &captureSocket{limit: int(binary.LittleEndian.Uint16(s[8:]))}
	conn := inlinePaddingSocket(wire, paddingType(s[10]), serverSide)
	source := sequenceReader(binary.LittleEndian.Uint64(s))
	conn.entropy = &source
	var trace strings.Builder
	now := time.Unix(0, 0)
	endpoint := &relayEndpoint{write: conn.writeInline}
	tx := endpoint.connection(func() time.Time { return now })
	defer tx.Close()
	tx.yieldAfterTime[clientSide] = now.Add(http2.YieldAfterDuration)
	for offset := 11; offset+2 < len(s); offset += 3 {
		size := int(binary.LittleEndian.Uint16(s[offset:]))
		if size == 0 {
			size = 65536
		}
		now = now.Add(time.Duration(s[offset+2]) * time.Millisecond)
		tx.readBuffers[clientSide] = relayBuffers.Get().(*relayBuffer)
		b := tx.readBuffers[clientSide][:size]
		for i := range b {
			b[i] = byte(i + offset)
		}
		before := endpoint.accepted
		tx.push(clientSide, serverSide, size)
		if tx.errors[serverSide] != nil || endpoint.accepted-before != size {
			panic("unexpected short push")
		}
		// All test blocks are nonempty. Only posting the next Pull resets the budget.
		yield := tx.bytesPassedWithoutYielding[clientSide] == 0
		trace.WriteString(strconv.Itoa(endpoint.pushes) + "/" + strconv.Itoa(tx.bytesPassedWithoutYielding[clientSide]))
		if yield {
			trace.WriteByte('+')
		} else {
			trace.WriteByte('-')
		}
	}
	return []string{trace.String(), joinWrites(wire.writes), wire.data.String()}
}

func TestRelayReference(t *testing.T) {
	if os.Getenv("NAIVE_CLIENT_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	rng := rand.New(rand.NewSource(154))
	var cases []string
	for i := 0; i < 240; i++ {
		b := make([]byte, 11)
		_, _ = rng.Read(b[:8])
		binary.LittleEndian.PutUint16(b[8:], []uint16{0, 137, 513, 1073, 4096}[i%5])
		b[10] = byte(i % 2)
		add := func(n, delay int) { b = append(b, byte(n), byte(n>>8), byte(delay)) }
		switch i / 2 % 3 {
		case 0:
			add(65536, 0)
			add(65535, 20)
			add(1, 1)
		case 1:
			add(16384, 10)
			add(16384, 10)
			add(1, 0)
			add(99, 21)
		case 2:
			add(100, 20)
			add(200, 0)
			add(201, 1)
			add(1023, 1)
			add(1024, 2)
		}
		for j := 0; j < 10; j++ {
			add(1+rng.Intn(2048), rng.Intn(9))
		}
		cases = append(cases, "B"+string(b))
	}
	peer.Compare(t, "NAIVE_CLIENT_REFERENCE", cases, projectRelay)
}

type readTraceWire struct {
	net.Conn
	input []byte
	limit int
	sizes []int
}

func (w *readTraceWire) Read(p []byte) (int, error) {
	w.sizes = append(w.sizes, len(p))
	if len(w.input) == 0 {
		return 0, io.EOF
	}
	if w.limit > 0 && w.limit < len(p) {
		p = p[:w.limit]
	}
	n := copy(p, w.input)
	w.input = w.input[n:]
	return n, nil
}

func projectReadRelay(input string) []string {
	data := []byte(input[1:])
	wire := &readTraceWire{input: data[3:], limit: int(binary.LittleEndian.Uint16(data))}
	conn := inlinePaddingSocket(wire, paddingType(data[2]), serverSide)
	var output strings.Builder
	var sizes []int
	var b [maxBufferSize]byte
	for {
		n, err := conn.Read(b[:], nil)
		if err == io.EOF {
			break
		}
		if err != nil || n == 0 {
			panic("padding read stalled")
		}
		sizes = append(sizes, n)
		output.Write(b[:n])
	}
	return []string{joinWrites(wire.sizes), joinWrites(sizes), output.String()}
}

func TestRelayReadReference(t *testing.T) {
	if os.Getenv("NAIVE_CLIENT_REFERENCE") == "" {
		t.Skip("C++ reference not configured")
	}
	rng := rand.New(rand.NewSource(8037))
	var cases []string
	for i := 0; i < 1500; i++ {
		limit := []uint16{1, 2, 3, 5, 31, 137, 255, 1024, 16384, 65535, 0}[i%11]
		padded := byte(1)
		if i%10 == 0 {
			padded = 0
		}
		b := binary.LittleEndian.AppendUint16([]byte{'V'}, limit)
		b = append(b, padded)
		for j := 0; j < 8; j++ {
			n, pad := rng.Intn(164), rng.Intn(45)
			if i%7 == 1 {
				pad = 0
			}
			if i%13 == 2 {
				n = 0
			}
			if j == 0 && i%11 >= 8 && i < 160 {
				n = 65535 - pad
			}
			b = binary.BigEndian.AppendUint16(b, uint16(n))
			b = append(b, byte(pad))
			off := len(b)
			b = append(b, make([]byte, n+pad)...)
			_, _ = rng.Read(b[off:])
		}
		if i%5 == 0 {
			b = b[:4+rng.Intn(len(b)-4)]
		} else {
			b = append(b, "trailing bytes after the eighth frame"...)
		}
		cases = append(cases, string(b))
	}
	peer.Compare(t, "NAIVE_CLIENT_REFERENCE", cases, projectReadRelay)
}
