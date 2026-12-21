// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/fipsmodule/mldsa/mldsa.cc.inc at ac39ea6853833c1f18fd23614091d11855e71752.

package mldsa

import (
	"encoding/binary"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/keccak"
)

func scalarEncode4(out []byte, s *scalar) {
	for i := 0; i < degree/2; i++ {
		a := s[2*i]
		b := s[2*i+1]
		out[i] = byte(a | (b << 4))
	}
}

func scalarEncode6(out []byte, s *scalar) {
	for i := 0; i < degree/4; i++ {
		a, b, c, d := s[4*i], s[4*i+1], s[4*i+2], s[4*i+3]
		out[3*i] = byte(a | b<<6)
		out[3*i+1] = byte(b>>2 | c<<4)
		out[3*i+2] = byte(c>>4 | d<<2)
	}
}

func scalarEncode10(out []byte, s *scalar) {
	for i := 0; i < degree/4; i++ {
		a, b, c, d := s[4*i], s[4*i+1], s[4*i+2], s[4*i+3]
		out[5*i] = byte(a)
		out[5*i+1] = byte(a>>8 | b<<2)
		out[5*i+2] = byte(b>>6 | c<<4)
		out[5*i+3] = byte(c>>4 | d<<6)
		out[5*i+4] = byte(d >> 2)
	}
}

func scalarDecode10(out *scalar, in []byte) {
	for i := 0; i < degree/4; i++ {
		v := binary.LittleEndian.Uint32(in[5*i:])
		out[4*i] = v & 0x3ff
		out[4*i+1] = (v >> 10) & 0x3ff
		out[4*i+2] = (v >> 20) & 0x3ff
		out[4*i+3] = v>>30 | uint32(in[5*i+4])<<2
	}
}

func scalarDecodeSigned18(out *scalar, in []byte) bool {
	const max = 1 << 17
	for i := 0; i < degree/4; i++ {
		b := in[9*i:]
		v0 := uint32(b[0]) | uint32(b[1])<<8 | uint32(b[2]&3)<<16
		v1 := uint32(b[2])>>2 | uint32(b[3])<<6 | uint32(b[4]&15)<<14
		v2 := uint32(b[4])>>4 | uint32(b[5])<<4 | uint32(b[6]&63)<<12
		v3 := uint32(b[6])>>6 | uint32(b[7])<<2 | uint32(b[8])<<10
		out[4*i] = modSub(max, v0)
		out[4*i+1] = modSub(max, v1)
		out[4*i+2] = modSub(max, v2)
		out[4*i+3] = modSub(max, v3)
	}
	return true
}

func scalarDecodeSigned20(out *scalar, in []byte) bool {
	const max = 1 << 19
	const mask = (1 << 20) - 1
	for i := 0; i < degree/4; i++ {
		a := binary.LittleEndian.Uint32(in[10*i:])
		b := binary.LittleEndian.Uint32(in[10*i+4:])
		c := binary.LittleEndian.Uint16(in[10*i+8:])
		out[4*i] = modSub(max, a&mask)
		out[4*i+1] = modSub(max, a>>20|(b&255)<<12)
		out[4*i+2] = modSub(max, (b>>8)&mask)
		out[4*i+3] = modSub(max, b>>28|uint32(c)<<4)
	}
	return true
}

func scalarFromKeccakBlockVartime(out *scalar, done *int, block *[168]byte) {
	for i := 0; i < 168 && *done < degree; i += 3 {
		v := uint32(block[i]) | uint32(block[i+1])<<8 | uint32(block[i+2]&0x7f)<<16
		if v < prime {
			out[*done] = v
			(*done)++
		}
	}
}

func scalarFromKeccakVartime(out *scalar, ctx *keccak.State) {
	done := 0
	for done < degree {
		var block [168]byte
		ctx.Squeeze(block[:])
		scalarFromKeccakBlockVartime(out, &done, &block)
	}
}

func scalarFromKeccakVartimeX2(out []scalar, ctx *[2]keccak.State) {
	var done [2]int
	for done[0] < degree || done[1] < degree {
		var blocks [2][168]byte
		keccak.SqueezeX2(ctx, [2][]byte{blocks[0][:], blocks[1][:]})
		scalarFromKeccakBlockVartime(&out[0], &done[0], &blocks[0])
		scalarFromKeccakBlockVartime(&out[1], &done[1], &blocks[1])
	}
}

func scalarSampleInBallVartime(out *scalar, seed []byte, tau int) {
	var ctx keccak.State
	ctx.Init(keccak.SHAKE256)
	ctx.Absorb(seed)
	var block [136]byte
	ctx.Squeeze(block[:])
	signs := binary.LittleEndian.Uint64(block[:])
	offset := 8
	*out = scalar{}
	for i := degree - tau; i < degree; i++ {
		var j int
		for {
			if offset == len(block) {
				ctx.Squeeze(block[:])
				offset = 0
			}
			j = int(block[offset])
			offset++
			if j <= i {
				break
			}
		}
		out[i] = out[j]
		out[j] = modSub(1, 2*uint32(signs&1))
		signs >>= 1
	}
}

func (p params) matrixExpandStep(out *scalar, rho []byte, index int) {
	var ctx keccak.State
	ctx.Init(keccak.SHAKE128)
	ctx.Absorb(rho)
	ctx.Absorb([]byte{byte(index % p.l), byte(index / p.l)})
	scalarFromKeccakVartime(out, &ctx)
}

func (p params) matrixExpandStepX2(out []scalar, rho []byte, index int) {
	var ctx [2]keccak.State
	ctx[0].Init(keccak.SHAKE128)
	ctx[1].Init(keccak.SHAKE128)
	ctx[0].Absorb(rho)
	ctx[1].Absorb(rho)
	ctx[0].Absorb([]byte{byte(index % p.l), byte(index / p.l)})
	ctx[1].Absorb([]byte{byte((index + 1) % p.l), byte((index + 1) / p.l)})
	scalarFromKeccakVartimeX2(out[index:index+2], &ctx)
}

func (p params) matrixExpand(out []scalar, rho []byte) {
	i := 0
	for ; i+2 <= p.k*p.l; i += 2 {
		p.matrixExpandStepX2(out, rho, i)
	}
	for ; i < p.k*p.l; i++ {
		p.matrixExpandStep(&out[i], rho, i)
	}
}

func vectorEncode(out []byte, v []scalar, bits int) {
	for i := range v {
		dst := out[i*bits*degree/8:]
		switch bits {
		case 4:
			scalarEncode4(dst, &v[i])
		case 6:
			scalarEncode6(dst, &v[i])
		case 10:
			scalarEncode10(dst, &v[i])
		default:
			panic("invalid vector encoding width")
		}
	}
}

func vectorDecode10(out []scalar, in []byte) {
	for i := range out {
		scalarDecode10(&out[i], in[i*10*degree/8:])
	}
}

func (p params) vectorDecodeSigned(out []scalar, in []byte) bool {
	bits := p.gamma1Bits + 1
	for i := range out {
		src := in[i*bits*degree/8:]
		if bits == 18 {
			if !scalarDecodeSigned18(&out[i], src) {
				return false
			}
		} else if !scalarDecodeSigned20(&out[i], src) {
			return false
		}
	}
	return true
}

func (p params) w1Encode(out []byte, v []scalar) { vectorEncode(out, v, p.w1Bits) }

func (p params) hintBitUnpack(h []scalar, in []byte) bool {
	vectorZero(h)
	index := 0
	for i := 0; i < p.k; i++ {
		limit := int(in[p.omega+i])
		if limit < index || limit > p.omega {
			return false
		}
		last := -1
		for index < limit {
			pos := int(in[index])
			index++
			if last >= 0 && pos <= last {
				return false
			}
			last = pos
			h[i][pos] = 1
		}
	}
	for ; index < p.omega; index++ {
		if in[index] != 0 {
			return false
		}
	}
	return true
}

type signature struct {
	cTilde []byte
	z, h   []scalar
}

func (p params) parseSignature(sig *signature, in *bs.CBS) bool {
	var z, hint bs.CBS
	return in.CopyBytes(sig.cTilde) &&
		in.GetBytes(&z, (p.gamma1Bits+1)*degree/8*p.l) &&
		p.vectorDecodeSigned(sig.z, z.Data()) &&
		in.GetBytes(&hint, p.omega+p.k) && p.hintBitUnpack(sig.h, hint.Data())
}
