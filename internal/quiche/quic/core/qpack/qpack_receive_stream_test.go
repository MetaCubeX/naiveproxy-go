package qpack

import (
	"reflect"
	"testing"
)

type receiveSequence struct {
	regions  [][]byte
	decoded  []string
	consumed []uint64
}

func (s *receiveSequence) GetReadableRegion() []byte {
	if len(s.regions) == 0 {
		return nil
	}
	return s.regions[0]
}
func (s *receiveSequence) MarkConsumed(n uint64) {
	s.consumed = append(s.consumed, n)
	s.regions = s.regions[1:]
}
func (s *receiveSequence) IsConnected() bool {
	return len(s.decoded) == 0 || s.decoded[len(s.decoded)-1] != "stop"
}
func (s *receiveSequence) Decode(data []byte) {
	if len(s.decoded) != len(s.consumed) || &data[0] != &s.regions[0][0] {
		panic("consumption must follow decoding of each readable region")
	}
	s.decoded = append(s.decoded, string(data))
}

func TestReceiveStreamOnDataAvailable(t *testing.T) {
	s := receiveSequence{regions: [][]byte{[]byte("first"), []byte("next")}}
	stream := NewReceiveStream(&s, &s, &s)
	stream.OnDataAvailable()
	s.regions = [][]byte{[]byte("stop"), []byte("unread")}
	stream.OnDataAvailable()
	if !reflect.DeepEqual(s.decoded, []string{"first", "next", "stop"}) ||
		!reflect.DeepEqual(s.consumed, []uint64{5, 4, 4}) || len(s.regions) != 1 {
		t.Fatalf("decoded %q, consumed %v, remaining %q", s.decoded, s.consumed, s.regions)
	}
}
