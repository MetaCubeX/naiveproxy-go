// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_instruction_encoder.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

import "github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"

type HuffmanEncoding int32

const (
	HuffmanEnabled HuffmanEncoding = iota
	HuffmanDisabled
)

type instructionEncoderState int32

const (
	encodeOpcode instructionEncoderState = iota
	encodeStartField
	encodeSBit
	encodeVarint
	encodeStartString
	encodeWriteString
)

type InstructionEncoder struct {
	huffmanEncoding HuffmanEncoding
	useHuffman      bool
	stringLength    int
	currentByte     byte
	state           instructionEncoderState
	instruction     *Instruction
	field           int
}

func NewInstructionEncoder(huffmanEncoding HuffmanEncoding) InstructionEncoder {
	return InstructionEncoder{huffmanEncoding: huffmanEncoding, state: encodeOpcode}
}

func (e *InstructionEncoder) Encode(instructionWithValues InstructionWithValues, output *[]byte) {
	e.state = encodeOpcode
	e.instruction = instructionWithValues.instruction
	e.field = 0
	for {
		switch e.state {
		case encodeOpcode:
			e.doOpcode()
		case encodeStartField:
			e.doStartField()
		case encodeSBit:
			e.doSBit(instructionWithValues.sBit)
		case encodeVarint:
			e.doVarintEncode(instructionWithValues.varint, instructionWithValues.varint2, output)
		case encodeStartString:
			e.doStartString(instructionWithValues.name, instructionWithValues.value)
		case encodeWriteString:
			e.doWriteString(instructionWithValues.name, instructionWithValues.value, output)
		}
		if e.field == len(e.instruction.fields) {
			break
		}
	}
}

func (e *InstructionEncoder) doOpcode() {
	e.currentByte = e.instruction.opcode.Value
	e.state = encodeStartField
}

func (e *InstructionEncoder) doStartField() {
	switch e.instruction.fields[e.field].typ {
	case fieldSBit:
		e.state = encodeSBit
		return
	case fieldVarint, fieldVarint2:
		e.state = encodeVarint
		return
	case fieldName, fieldValue:
		e.state = encodeStartString
		return
	}
}

func (e *InstructionEncoder) doSBit(sBit bool) {
	if sBit {
		e.currentByte |= e.instruction.fields[e.field].param
	}
	e.field++
	e.state = encodeStartField
}

func (e *InstructionEncoder) doVarintEncode(varint, varint2 uint64, output *[]byte) {
	field := e.instruction.fields[e.field]
	var integerToEncode uint64
	switch field.typ {
	case fieldVarint:
		integerToEncode = varint
	case fieldVarint2:
		integerToEncode = varint2
	default:
		integerToEncode = uint64(e.stringLength)
	}
	hpack.EncodeVarint(e.currentByte, field.param, integerToEncode, output)
	e.currentByte = 0
	if field.typ == fieldVarint || field.typ == fieldVarint2 {
		e.field++
		e.state = encodeStartField
		return
	}
	e.state = encodeWriteString
}

func (e *InstructionEncoder) doStartString(name, value string) {
	field := e.instruction.fields[e.field]
	stringToWrite := value
	if field.typ == fieldName {
		stringToWrite = name
	}
	e.stringLength = len(stringToWrite)
	if e.huffmanEncoding == HuffmanEnabled {
		encodedSize := hpack.HuffmanSize(stringToWrite)
		e.useHuffman = encodedSize < e.stringLength
		if e.useHuffman {
			e.currentByte |= 1 << field.param
			e.stringLength = encodedSize
		}
	}
	e.state = encodeVarint
}

func (e *InstructionEncoder) doWriteString(name, value string, output *[]byte) {
	stringToWrite := value
	if e.instruction.fields[e.field].typ == fieldName {
		stringToWrite = name
	}
	if e.useHuffman {
		hpack.HuffmanEncode(stringToWrite, e.stringLength, output)
	} else {
		*output = append(*output, stringToWrite...)
	}
	e.field++
	e.state = encodeStartField
}
