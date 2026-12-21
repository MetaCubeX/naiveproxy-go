package core

import (
	"testing"
)

type receiveSequence struct {
	*qpackReceiveStream
	decoded []string
}

func (s *receiveSequence) Decode(data []byte) {
	if &data[0] != &s.sequencer.GetReadableRegion()[0] {
		panic("consumption must follow decoding of each readable region")
	}
	s.decoded = append(s.decoded, string(data))
}

func TestQpackReceiveStreamOnDataAvailable(t *testing.T) {
	s := newTestSpdySession(1 << 18)
	var seq receiveSequence
	seq.qpackReceiveStream = newQpackReceiveStream(newPendingStream(7, s.Session), &seq)
	deliverControl(seq.Stream, []byte("first"))
	deliverControl(seq.Stream, []byte("next"))
	if len(seq.decoded) != 2 || seq.decoded[0] != "first" || seq.decoded[1] != "next" || seq.sequencer.numBytesConsumed() != 9 {
		t.Fatal(seq.decoded, seq.sequencer.numBytesConsumed())
	}
	seq.sequencer.stopReading()
	deliverControl(seq.Stream, []byte("unread"))
	if len(seq.decoded) != 2 || seq.sequencer.numBytesConsumed() != 15 {
		t.Fatal(seq.decoded, seq.sequencer.numBytesConsumed())
	}
}
