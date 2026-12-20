package qpack

import (
	"errors"
	"reflect"
	"testing"
)

type sendSequence struct {
	events  []string
	failure error
}

func (s *sendSequence) ScopedPacketFlusher() func() {
	s.events = append(s.events, "begin")
	return func() { s.events = append(s.events, "flush") }
}
func (s *sendSequence) WriteOrBufferData(data []byte, fin bool) error {
	if fin {
		panic("unexpected QPACK FIN")
	}
	s.events = append(s.events, string(data))
	return s.failure
}
func (*sendSequence) BufferedDataBytes() uint64 { return 27 }

func TestSendStreamWritesTypeOnceBeforePayload(t *testing.T) {
	for _, failure := range []error{nil, errors.New("cannot write stream type")} {
		s := &sendSequence{failure: failure}
		stream := NewSendStream(s, 2)
		stream.WriteStreamData([]byte("first"))
		s.failure = nil
		stream.WriteStreamData([]byte("second"))
		want := []string{"begin", "\x02", "first", "flush", "begin", "second", "flush"}
		if failure != nil {
			want = []string{"begin", "\x02", "flush", "begin", "flush"}
		}
		if stream.Err != failure || stream.NumBytesBuffered() != 27 || !reflect.DeepEqual(s.events, want) {
			t.Fatalf("err %v, buffered %v, calls %#v, want %#v", stream.Err, stream.NumBytesBuffered(), s.events, want)
		}
	}
}
