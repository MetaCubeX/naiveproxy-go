// Go stream and slice adapters for QUIC variable-length integers.
package core

import (
	"io"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

// ReadVarInt reads a single VarInt62 from an ordered QUIC stream without
// reading ahead. A partial value at stream EOF is reported as unexpected EOF.
func ReadVarInt(stream io.Reader) (uint64, error) {
	var b [8]byte
	if _, err := io.ReadFull(stream, b[:1]); err != nil {
		return 0, err
	}
	r := common.NewDataReader(b[:])
	n := r.PeekVarInt62Length()
	if n > 1 {
		if _, err := io.ReadFull(stream, b[1:n]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	var value uint64
	r.ReadVarInt62(&value)
	return value, nil
}

// WriteVarInt appends a VarInt62 to dst. If value exceeds 62 bits it returns nil.
func WriteVarInt(dst []byte, value uint64) []byte {
	var b [8]byte
	w := common.NewDataWriter(b[:])
	if !w.WriteVarInt62(value) {
		return nil
	}
	return append(dst, w.Data()...)
}
