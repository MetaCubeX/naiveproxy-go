// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_instructions.{h,cc} in NaiveProxy v154.0.8037.49-5.

package qpack

type InstructionOpcode struct{ Value, Mask byte }
type instructionFieldType int32

const (
	fieldSBit instructionFieldType = iota
	fieldVarint
	fieldVarint2
	fieldName
	fieldValue
)

type instructionField struct {
	typ   instructionFieldType
	param byte
}

type Instruction struct {
	opcode InstructionOpcode
	fields []instructionField
}

type Language []*Instruction

var (
	insertWithNameReferenceInstruction = &Instruction{
		InstructionOpcode{0b10000000, 0b10000000},
		[]instructionField{{fieldSBit, 0b01000000}, {fieldVarint, 6}, {fieldValue, 7}},
	}
	insertWithoutNameReferenceInstruction = &Instruction{
		InstructionOpcode{0b01000000, 0b11000000},
		[]instructionField{{fieldName, 5}, {fieldValue, 7}},
	}
	duplicateInstruction = &Instruction{
		InstructionOpcode{0b00000000, 0b11100000},
		[]instructionField{{fieldVarint, 5}},
	}
	setDynamicTableCapacityInstruction = &Instruction{
		InstructionOpcode{0b00100000, 0b11100000},
		[]instructionField{{fieldVarint, 5}},
	}
	encoderStreamLanguage = Language{
		insertWithNameReferenceInstruction, insertWithoutNameReferenceInstruction,
		duplicateInstruction, setDynamicTableCapacityInstruction,
	}

	insertCountIncrementInstruction = &Instruction{
		InstructionOpcode{0b00000000, 0b11000000},
		[]instructionField{{fieldVarint, 6}},
	}
	headerAcknowledgementInstruction = &Instruction{
		InstructionOpcode{0b10000000, 0b10000000},
		[]instructionField{{fieldVarint, 7}},
	}
	streamCancellationInstruction = &Instruction{
		InstructionOpcode{0b01000000, 0b11000000},
		[]instructionField{{fieldVarint, 6}},
	}
	decoderStreamLanguage = Language{
		insertCountIncrementInstruction, headerAcknowledgementInstruction, streamCancellationInstruction,
	}

	prefixInstruction = &Instruction{
		InstructionOpcode{0b00000000, 0b00000000},
		[]instructionField{{fieldVarint, 8}, {fieldSBit, 0b10000000}, {fieldVarint2, 7}},
	}
	prefixLanguage = Language{prefixInstruction}

	indexedHeaderFieldInstruction = &Instruction{
		InstructionOpcode{0b10000000, 0b10000000},
		[]instructionField{{fieldSBit, 0b01000000}, {fieldVarint, 6}},
	}
	indexedHeaderFieldPostBaseInstruction = &Instruction{
		InstructionOpcode{0b00010000, 0b11110000},
		[]instructionField{{fieldVarint, 4}},
	}
	literalHeaderFieldNameReferenceInstruction = &Instruction{
		InstructionOpcode{0b01000000, 0b11000000},
		[]instructionField{{fieldSBit, 0b00010000}, {fieldVarint, 4}, {fieldValue, 7}},
	}
	literalHeaderFieldPostBaseInstruction = &Instruction{
		InstructionOpcode{0b00000000, 0b11110000},
		[]instructionField{{fieldVarint, 3}, {fieldValue, 7}},
	}
	literalHeaderFieldInstruction = &Instruction{
		InstructionOpcode{0b00100000, 0b11100000},
		[]instructionField{{fieldName, 3}, {fieldValue, 7}},
	}
	requestStreamLanguage = Language{
		indexedHeaderFieldInstruction, indexedHeaderFieldPostBaseInstruction,
		literalHeaderFieldNameReferenceInstruction, literalHeaderFieldPostBaseInstruction,
		literalHeaderFieldInstruction,
	}
)

type InstructionWithValues struct {
	instruction     *Instruction
	sBit            bool
	varint, varint2 uint64
	name, value     string
}

func insertWithNameReference(isStatic bool, nameIndex uint64, value string) InstructionWithValues {
	return InstructionWithValues{
		instruction: insertWithNameReferenceInstruction,
		sBit:        isStatic,
		varint:      nameIndex,
		value:       value,
	}
}

func insertWithoutNameReference(name, value string) InstructionWithValues {
	return InstructionWithValues{
		instruction: insertWithoutNameReferenceInstruction,
		name:        name,
		value:       value,
	}
}

func duplicate(index uint64) InstructionWithValues {
	return InstructionWithValues{instruction: duplicateInstruction, varint: index}
}

func setDynamicTableCapacity(capacity uint64) InstructionWithValues {
	return InstructionWithValues{instruction: setDynamicTableCapacityInstruction, varint: capacity}
}

func insertCountIncrement(increment uint64) InstructionWithValues {
	return InstructionWithValues{instruction: insertCountIncrementInstruction, varint: increment}
}

func headerAcknowledgement(streamID uint64) InstructionWithValues {
	return InstructionWithValues{instruction: headerAcknowledgementInstruction, varint: streamID}
}

func streamCancellation(streamID uint64) InstructionWithValues {
	return InstructionWithValues{instruction: streamCancellationInstruction, varint: streamID}
}

func prefix(requiredInsertCount uint64) InstructionWithValues {
	return InstructionWithValues{
		instruction: prefixInstruction,
		varint:      requiredInsertCount,
		varint2:     0,     // Delta Base.
		sBit:        false, // Delta Base sign.
	}
}

func indexedHeaderField(isStatic bool, index uint64) InstructionWithValues {
	return InstructionWithValues{
		instruction: indexedHeaderFieldInstruction,
		sBit:        isStatic,
		varint:      index,
	}
}

func literalHeaderFieldNameReference(isStatic bool, index uint64, value string) InstructionWithValues {
	return InstructionWithValues{
		instruction: literalHeaderFieldNameReferenceInstruction,
		sBit:        isStatic,
		varint:      index,
		value:       value,
	}
}

func literalHeaderField(name, value string) InstructionWithValues {
	return InstructionWithValues{
		instruction: literalHeaderFieldInstruction,
		name:        name,
		value:       value,
	}
}
