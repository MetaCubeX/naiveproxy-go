// Copyright 2025 Google Inc. All Rights Reserved.
// MIT license. See licenses/brotli.txt.
// Go translation of third_party/brotli/dec/prefix.c in NaiveProxy v154.0.8037.49-5.

package brotli

import "testing"

// Compare the compiled prefix_inc.h data with the alternative initialization
// path in BrotliDecoderInitCmdLut.
func TestCmdLUT(t *testing.T) {
	for i, item := range decoderInitCmdLUT() {
		if cmdLUT[i] != item {
			t.Fatalf("command %d = %v, want %v", i, cmdLUT[i], item)
		}
	}
}

func decoderInitCmdLUT() (items [704]cmdLUTElement) {
	kInsertLengthExtraBits := [24]byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x02, 0x03, 0x03,
		0x04, 0x04, 0x05, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0C, 0x0E, 0x18}
	kCopyLengthExtraBits := [24]byte{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x02, 0x02,
		0x03, 0x03, 0x04, 0x04, 0x05, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x18}
	kCellPos := [11]byte{0, 1, 0, 1, 8, 9, 2, 16, 10, 17, 18}

	var insertLengthOffsets, copyLengthOffsets [24]uint16
	copyLengthOffsets[0] = 2
	for i := 0; i < 23; i++ {
		insertLengthOffsets[i+1] = insertLengthOffsets[i] + (1 << kInsertLengthExtraBits[i])
		copyLengthOffsets[i+1] = copyLengthOffsets[i] + (1 << kCopyLengthExtraBits[i])
	}
	for symbol := range items {
		item := &items[symbol]
		cellIdx := symbol >> 6
		cellPos := int(kCellPos[cellIdx])
		copyCode := ((cellPos << 3) & 0x18) + (symbol & 7)
		copyLenOffset := copyLengthOffsets[copyCode]
		insertCode := (cellPos & 0x18) + ((symbol >> 3) & 7)
		item.copyLenExtraBits = kCopyLengthExtraBits[copyCode]
		if copyLenOffset > 4 {
			item.context = 3
		} else {
			item.context = byte(copyLenOffset) - 2
		}
		item.copyLenOffset = copyLenOffset
		if cellIdx >= 2 {
			item.distanceCode = -1
		}
		item.insertLenExtraBits = kInsertLengthExtraBits[insertCode]
		item.insertLenOffset = insertLengthOffsets[insertCode]
	}
	return
}
