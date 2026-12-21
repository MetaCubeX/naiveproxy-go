// Copyright 2023 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/keccak/keccak.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package keccak implements the Keccak sponge used by ML-DSA and ML-KEM.
package keccak

import (
	"encoding/binary"
	"math/bits"
)

// Config selects a SHA3 or SHAKE variant. cSHAKE uses a separate initializer
// in BoringSSL and is not used by the client.
type Config int32

const (
	SHA3_256 Config = iota
	SHA3_512
	SHAKE128
	SHAKE256
	TurboSHAKE128
	TurboSHAKE256
)

type phase int32

const (
	phaseAbsorb phase = iota
	phaseSqueeze
)

type State struct {
	state                                                  [25]uint64
	config                                                 Config
	phase                                                  phase
	requiredOutLen, rateBytes, absorbOffset, squeezeOffset int
}

var roundConstants = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
	0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
	0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
	0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
	0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
	0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
	0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

func keccakF(state *[25]uint64, numRounds int) {
	for round := 24 - numRounds; round < 24; round++ {
		var c [5]uint64
		for x := 0; x < 5; x++ {
			c[x] = state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
		}
		for x := 0; x < 5; x++ {
			next := bits.RotateLeft64(c[(x+1)%5], 1)
			d := c[(x+4)%5] ^ next
			for y := 0; y < 5; y++ {
				state[y*5+x] ^= d
			}
		}
		prevValue := state[1]
		piRhoStep := func(index, rotation int) {
			value := bits.RotateLeft64(prevValue, rotation)
			prevValue = state[index]
			state[index] = value
		}
		piRhoStep(10, 1)
		piRhoStep(7, 3)
		piRhoStep(11, 6)
		piRhoStep(17, 10)
		piRhoStep(18, 15)
		piRhoStep(3, 21)
		piRhoStep(5, 28)
		piRhoStep(16, 36)
		piRhoStep(8, 45)
		piRhoStep(21, 55)
		piRhoStep(24, 2)
		piRhoStep(4, 14)
		piRhoStep(15, 27)
		piRhoStep(23, 41)
		piRhoStep(19, 56)
		piRhoStep(13, 8)
		piRhoStep(12, 25)
		piRhoStep(2, 43)
		piRhoStep(20, 62)
		piRhoStep(14, 18)
		piRhoStep(22, 39)
		piRhoStep(9, 61)
		piRhoStep(6, 20)
		piRhoStep(1, 44)
		for y := 0; y < 5; y++ {
			row := state[5*y:]
			origX0, origX1 := row[0], row[1]
			row[0] ^= ^origX1 & row[2]
			row[1] ^= ^row[2] & row[3]
			row[2] ^= ^row[3] & row[4]
			row[3] ^= ^row[4] & origX0
			row[4] ^= ^origX0 & origX1
		}
		state[0] ^= roundConstants[round]
	}
}

// The Go implementation has no vector_size type. Keep the paired state
// transitions and run the two independent permutations with scalar words.
func keccakFX2(state0, state1 *[25]uint64) {
	keccakF(state0, 24)
	keccakF(state1, 24)
}

func (s *State) Init(config Config) {
	var capacity, required int
	switch config {
	case SHA3_256:
		capacity, required = 512/8, 32
	case SHA3_512:
		capacity, required = 1024/8, 64
	case SHAKE128, TurboSHAKE128:
		capacity = 256 / 8
	case SHAKE256, TurboSHAKE256:
		capacity = 512 / 8
	default:
		panic("invalid Keccak configuration")
	}
	*s = State{
		config:         config,
		phase:          phaseAbsorb,
		requiredOutLen: required,
		rateBytes:      200 - capacity,
	}
}

func (s *State) numRounds() int {
	if s.config == TurboSHAKE128 || s.config == TurboSHAKE256 {
		return 12
	}
	return 24
}

func Keccak(out, in []byte, config Config) {
	var s State
	s.Init(config)
	if s.requiredOutLen != 0 && len(out) != s.requiredOutLen {
		panic("wrong SHA3 output length")
	}
	s.Absorb(in)
	s.Squeeze(out)
}

// ShortX2 processes equal-length inputs shorter than a full block.
// Both outputs have the same length, as required by SqueezeX2.
func ShortX2(outs, ins [2][]byte, config Config) {
	if len(ins[0]) != len(ins[1]) || len(outs[0]) != len(outs[1]) || config > SHAKE256 {
		panic("invalid Keccak X2 parameters")
	}
	var ctx [2]State
	for i := range ctx {
		ctx[i].Init(config)
		if ctx[i].requiredOutLen != 0 && len(outs[i]) != ctx[i].requiredOutLen {
			panic("wrong SHA3 output length")
		}
		if len(ins[i]) >= ctx[i].rateBytes {
			panic("input too long for Keccak ShortX2")
		}
		ctx[i].Absorb(ins[i])
	}
	SqueezeX2(&ctx, outs)
}

func (s *State) xorByte(i int, v byte) { s.state[i/8] ^= uint64(v) << (8 * (i % 8)) }

func (s *State) Absorb(in []byte) {
	if s.phase == phaseSqueeze || s.rateBytes == 0 {
		panic("invalid Keccak absorb state")
	}
	rateWords := s.rateBytes / 8
	if s.absorbOffset != 0 {
		first := s.rateBytes - s.absorbOffset
		for i := 0; i < first && i < len(in); i++ {
			s.xorByte(s.absorbOffset+i, in[i])
		}
		if first > len(in) {
			s.absorbOffset += len(in)
			return
		}
		keccakF(&s.state, s.numRounds())
		in = in[first:]
	}
	for len(in) >= s.rateBytes {
		for i := 0; i < rateWords; i++ {
			s.state[i] ^= binary.LittleEndian.Uint64(in[8*i:])
		}
		keccakF(&s.state, s.numRounds())
		in = in[s.rateBytes:]
	}
	for i, b := range in {
		s.xorByte(i, b)
	}
	s.absorbOffset = len(in)
}

func (s *State) terminator() byte {
	switch s.config {
	case SHA3_256, SHA3_512:
		return 6
	case SHAKE128, SHAKE256, TurboSHAKE128, TurboSHAKE256:
		return 0x1f
	default:
		panic("invalid Keccak configuration")
	}
}

func (s *State) finalize() {
	s.xorByte(s.absorbOffset, s.terminator())
	s.xorByte(s.rateBytes-1, 0x80)
	keccakF(&s.state, s.numRounds())
}

func finalizeX2(ctx *[2]State) {
	for i := range ctx {
		s := &ctx[i]
		s.xorByte(s.absorbOffset, s.terminator())
		s.xorByte(s.rateBytes-1, 0x80)
	}
	keccakFX2(&ctx[0].state, &ctx[1].state)
}

// Read the state as little-endian bytes on every host.
func (s *State) copyBytes(out []byte, offset int) {
	for i := range out {
		off := offset + i
		out[i] = byte(s.state[off/8] >> (8 * (off % 8)))
	}
}

func (s *State) Squeeze(out []byte) {
	if s.rateBytes == 0 || s.requiredOutLen != 0 && (s.phase == phaseSqueeze || len(out) != s.requiredOutLen) {
		panic("invalid Keccak squeeze state")
	}
	if s.phase == phaseAbsorb {
		s.finalize()
		s.phase = phaseSqueeze
	}
	for len(out) > 0 {
		if s.squeezeOffset == s.rateBytes {
			keccakF(&s.state, s.numRounds())
			s.squeezeOffset = 0
		}
		remaining := s.rateBytes - s.squeezeOffset
		todo := len(out)
		if todo > remaining {
			todo = remaining
		}
		s.copyBytes(out[:todo], s.squeezeOffset)
		out = out[todo:]
		s.squeezeOffset += todo
	}
}

// SqueezeX2 writes two equal-length results. Both contexts must have the
// same configuration and have absorbed and squeezed the same byte counts.
func SqueezeX2(ctx *[2]State, outs [2][]byte) {
	s, other := &ctx[0], &ctx[1]
	outLen := len(outs[0])
	if outLen != len(outs[1]) || s.rateBytes == 0 || s.config > SHAKE256 {
		panic("invalid Keccak X2 parameters")
	}
	for i := range ctx {
		if ctx[i].requiredOutLen != 0 && (ctx[i].phase == phaseSqueeze || outLen != ctx[i].requiredOutLen) {
			panic("invalid Keccak X2 squeeze state")
		}
	}
	if s.phase != other.phase || s.config != other.config ||
		s.absorbOffset != other.absorbOffset || s.squeezeOffset != other.squeezeOffset ||
		s.rateBytes != other.rateBytes {
		panic("mismatched Keccak X2 states")
	}
	if s.phase == phaseAbsorb {
		finalizeX2(ctx)
		s.phase = phaseSqueeze
	}
	optr := outs
	for outLen > 0 {
		if s.squeezeOffset == s.rateBytes {
			keccakFX2(&s.state, &other.state)
			s.squeezeOffset = 0
		}
		remaining := s.rateBytes - s.squeezeOffset
		todo := outLen
		if todo > remaining {
			todo = remaining
		}
		for i := range ctx {
			ctx[i].copyBytes(optr[i][:todo], s.squeezeOffset)
			optr[i] = optr[i][todo:]
		}
		outLen -= todo
		s.squeezeOffset += todo
	}
	other.phase = s.phase
	other.config = s.config
	other.absorbOffset = s.absorbOffset
	other.squeezeOffset = s.squeezeOffset
	other.rateBytes = s.rateBytes
}
