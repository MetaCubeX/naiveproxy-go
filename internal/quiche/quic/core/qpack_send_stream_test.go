package core

import (
	"reflect"
	"testing"
)

type sendSequence struct {
	streamFrameHandler
	events []string
}

func (s *sendSequence) ScopedPacketFlusher() func() {
	s.events = append(s.events, "begin")
	return func() { s.events = append(s.events, "flush") }
}
func (s *sendSequence) WriteOrBufferData(data []byte, fin bool) {
	if fin {
		panic("unexpected QPACK FIN")
	}
	s.events = append(s.events, string(data))
}
func (*sendSequence) BufferedDataBytes() uint64 { return 27 }

func TestSendStreamWritesTypeOnceBeforePayload(t *testing.T) {
	s := &sendSequence{}
	stream := newQpackSendStream(s, 2)
	stream.WriteStreamData([]byte("first"))
	stream.WriteStreamData([]byte("second"))
	want := []string{"begin", "\x02", "first", "flush", "begin", "second", "flush"}
	if stream.NumBytesBuffered() != 27 || !reflect.DeepEqual(s.events, want) {
		t.Fatalf("buffered %v, calls %#v, want %#v", stream.NumBytesBuffered(), s.events, want)
	}
}
