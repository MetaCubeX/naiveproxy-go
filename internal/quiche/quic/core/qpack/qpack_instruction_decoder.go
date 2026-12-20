// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_instruction_decoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/decoder"
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
)

const stringLiteralLengthLimit = 1024 * 1024

type InstructionErrorCode int32

const (
	IntegerTooLarge InstructionErrorCode = iota
	StringLiteralTooLong
	HuffmanEncodingError
)

type InstructionDelegate interface {
	OnInstructionDecoded(*Instruction) bool
	OnInstructionDecodingError(InstructionErrorCode, string)
}

type instructionDecoderState int32

const (
	startInstruction instructionDecoderState = iota
	startField
	readBit
	varintStart
	varintResume
	varintDone
	readString
	readStringDone
)

type InstructionDecoder struct {
	language         Language
	delegate         InstructionDelegate
	sBit             bool
	varint, varint2  uint64
	name, value      []byte
	isHuffmanEncoded bool
	stringLength     int
	varintDecoder    hpack.HpackVarintDecoder
	huffmanDecoder   hpack.HpackHuffmanDecoder
	errorDetected    bool
	state            instructionDecoderState
	instruction      *Instruction
	field            int
}

func NewInstructionDecoder(language Language, delegate InstructionDelegate) InstructionDecoder {
	return InstructionDecoder{language: language, delegate: delegate, state: startInstruction}
}

func (d *InstructionDecoder) Decode(data []byte) bool {
	if d.errorDetected {
		return false
	}
	if len(data) == 0 {
		return true
	}
	for {
		success := true
		bytesConsumed := 0
		switch d.state {
		case startInstruction:
			success = d.doStartInstruction(data)
		case startField:
			success = d.doStartField()
		case readBit:
			success = d.doReadBit(data)
		case varintStart:
			success = d.doVarintStart(data, &bytesConsumed)
		case varintResume:
			success = d.doVarintResume(data, &bytesConsumed)
		case varintDone:
			success = d.doVarintDone()
		case readString:
			success = d.doReadString(data, &bytesConsumed)
		case readStringDone:
			success = d.doReadStringDone()
		}
		if !success {
			return false
		}
		data = data[bytesConsumed:]
		if len(data) == 0 && d.state != startField &&
			d.state != varintDone && d.state != readStringDone {
			return true
		}
	}
}

func (d *InstructionDecoder) AtInstructionBoundary() bool { return d.state == startInstruction }

func (d *InstructionDecoder) doStartInstruction(data []byte) bool {
	d.instruction = d.lookupOpcode(data[0])
	d.field = 0
	d.state = startField
	return true
}

func (d *InstructionDecoder) doStartField() bool {
	if d.field == len(d.instruction.fields) {
		if !d.delegate.OnInstructionDecoded(d.instruction) {
			return false
		}
		d.state = startInstruction
		return true
	}
	switch d.instruction.fields[d.field].typ {
	case fieldSBit, fieldName, fieldValue:
		d.state = readBit
		return true
	case fieldVarint, fieldVarint2:
		d.state = varintStart
		return true
	default:
		return false
	}
}

func (d *InstructionDecoder) doReadBit(data []byte) bool {
	field := d.instruction.fields[d.field]
	switch field.typ {
	case fieldSBit:
		bitmask := field.param
		d.sBit = data[0]&bitmask == bitmask
		d.field++
		d.state = startField
		return true
	case fieldName, fieldValue:
		prefixLength := field.param
		bitmask := byte(1 << prefixLength)
		d.isHuffmanEncoded = data[0]&bitmask == bitmask
		d.state = varintStart
		return true
	default:
		return false
	}
}

func (d *InstructionDecoder) doVarintStart(data []byte, bytesConsumed *int) bool {
	buffer := decoder.New(data[1:])
	status := d.varintDecoder.Start(data[0], d.instruction.fields[d.field].param, &buffer)
	*bytesConsumed = 1 + buffer.Offset()
	switch status {
	case hpack.DecodeDone:
		d.state = varintDone
		return true
	case hpack.DecodeInProgress:
		d.state = varintResume
		return true
	case hpack.DecodeError:
		d.onError(IntegerTooLarge, "Encoded integer too large.")
		return false
	default:
		return false
	}
}

func (d *InstructionDecoder) doVarintResume(data []byte, bytesConsumed *int) bool {
	buffer := decoder.New(data)
	status := d.varintDecoder.Resume(&buffer)
	*bytesConsumed = buffer.Offset()
	switch status {
	case hpack.DecodeDone:
		d.state = varintDone
		return true
	case hpack.DecodeInProgress:
		return true
	case hpack.DecodeError:
		d.onError(IntegerTooLarge, "Encoded integer too large.")
		return false
	default:
		return false
	}
}

func (d *InstructionDecoder) doVarintDone() bool {
	field := d.instruction.fields[d.field]
	if field.typ == fieldVarint {
		d.varint = d.varintDecoder.Value()
		d.field++
		d.state = startField
		return true
	}
	if field.typ == fieldVarint2 {
		d.varint2 = d.varintDecoder.Value()
		d.field++
		d.state = startField
		return true
	}
	if d.varintDecoder.Value() > stringLiteralLengthLimit {
		d.onError(StringLiteralTooLong, "String literal too long.")
		return false
	}
	d.stringLength = int(d.varintDecoder.Value())
	target := &d.value
	if field.typ == fieldName {
		target = &d.name
	}
	*target = (*target)[:0]
	if d.stringLength == 0 {
		d.field++
		d.state = startField
		return true
	}
	if cap(*target) < d.stringLength {
		*target = make([]byte, 0, d.stringLength)
	}
	d.state = readString
	return true
}

func (d *InstructionDecoder) doReadString(data []byte, bytesConsumed *int) bool {
	target := &d.value
	if d.instruction.fields[d.field].typ == fieldName {
		target = &d.name
	}
	*bytesConsumed = d.stringLength - len(*target)
	if *bytesConsumed > len(data) {
		*bytesConsumed = len(data)
	}
	*target = append(*target, data[:*bytesConsumed]...)
	if len(*target) == d.stringLength {
		d.state = readStringDone
	}
	return true
}

func (d *InstructionDecoder) doReadStringDone() bool {
	target := &d.value
	if d.instruction.fields[d.field].typ == fieldName {
		target = &d.name
	}
	if d.isHuffmanEncoded {
		d.huffmanDecoder.Reset()
		var decodedValue []byte
		d.huffmanDecoder.Decode(*target, &decodedValue)
		if !d.huffmanDecoder.InputProperlyTerminated() {
			d.onError(HuffmanEncodingError, "Error in Huffman-encoded string.")
			return false
		}
		*target = decodedValue
	}
	d.field++
	d.state = startField
	return true
}

func (d *InstructionDecoder) lookupOpcode(b byte) *Instruction {
	for _, instruction := range d.language {
		if b&instruction.opcode.Mask == instruction.opcode.Value {
			return instruction
		}
	}
	return nil
}

func (d *InstructionDecoder) onError(errorCode InstructionErrorCode, errorMessage string) {
	d.errorDetected = true
	d.delegate.OnInstructionDecodingError(errorCode, errorMessage)
}
