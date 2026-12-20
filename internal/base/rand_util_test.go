package base

import (
	"bytes"
	"encoding/binary"
	"io"
	"math"
	"testing"
	"testing/iotest"
)

func TestRandUint64(t *testing.T) {
	var raw [8]byte
	binary.LittleEndian.PutUint64(raw[:], 0x0123456789abcdef)
	got, err := RandUint64(iotest.OneByteReader(bytes.NewReader(raw[:])))
	if err != nil || got != 0x0123456789abcdef {
		t.Fatalf("got %x, %v", got, err)
	}
	if _, err := RandUint64(bytes.NewReader(raw[:7])); err != io.ErrUnexpectedEOF {
		t.Fatalf("partial random word returned %v", err)
	}
}

func TestRandIntInclusive(t *testing.T) {
	var raw [16]byte
	// The largest word is outside RandGenerator's acceptable range.
	binary.LittleEndian.PutUint64(raw[:8], math.MaxUint64)
	binary.LittleEndian.PutUint64(raw[8:], math.MaxUint32)
	if got, err := RandIntInclusive(bytes.NewReader(raw[:]), math.MinInt32, math.MaxInt32); err != nil || got != math.MaxInt32 {
		t.Errorf("full range returned %d, %v", got, err)
	}
	if _, err := RandIntInclusive(bytes.NewReader(raw[:8]), -2, 2); err != io.EOF {
		t.Fatalf("retry returned %v", err)
	}
}
