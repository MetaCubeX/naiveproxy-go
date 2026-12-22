// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_random.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"crypto/rand"
	"encoding/binary"
	"io"
	"math/bits"
)

// QuicheRandom keeps the thread-local xoshiro256++ state on one client's
// network sequence. Only that sequence can advance it. Connection IDs,
// challenges and other unpredictable values use the secure reader.
type QuicheRandom struct {
	secure io.Reader
	state  [4]uint64
	seeded bool
}

func (q *QuicheRandom) xoshiro256InitializeRNGStateMember() (uint64, error) {
	return q.randUint64()
}

// QUICHE initializes its thread-local state on the first InsecureRandUint64.
// The client's first use is the transport parameter shuffle, before packet
// creation. Seed there so a failed entropy read can abort the handshake.
func (q *QuicheRandom) initializeXoshiro256() error {
	if q.seeded {
		return nil
	}
	for i := range q.state {
		v, err := q.xoshiro256InitializeRNGStateMember()
		if err != nil {
			return err
		}
		q.state[i] = v
	}
	q.seeded = true
	return nil
}

func (q *QuicheRandom) xoshiro256PlusPlus() uint64 {
	rngState := &q.state
	result := bits.RotateLeft64(rngState[0]+rngState[3], 23) + rngState[0]
	t := rngState[1] << 17
	rngState[2] ^= rngState[0]
	rngState[3] ^= rngState[1]
	rngState[1] ^= rngState[2]
	rngState[0] ^= rngState[3]
	rngState[2] ^= t
	rngState[3] = bits.RotateLeft64(rngState[3], 45)
	return result
}

func NewQuicheRandom(src io.Reader) *QuicheRandom {
	if src == nil {
		src = rand.Reader
	}
	return &QuicheRandom{secure: src}
}

func (q *QuicheRandom) randBytes(dst []byte) error {
	_, err := io.ReadFull(q.secure, dst)
	return err
}

// RandBytes(&result, sizeof(result)) with a uint32_t destination on
// NaiveProxy's little-endian reference targets.
func (q *QuicheRandom) randUint32() (uint32, error) {
	var b [4]byte
	err := q.randBytes(b[:])
	return binary.LittleEndian.Uint32(b[:]), err
}

func (q *QuicheRandom) randUint64() (uint64, error) {
	var b [8]byte
	err := q.randBytes(b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

func (q *QuicheRandom) insecureRandBytes(data []byte) {
	for len(data) >= 8 {
		randomBytes64 := q.xoshiro256PlusPlus()
		binary.LittleEndian.PutUint64(data, randomBytes64)
		data = data[8:]
	}
	if len(data) > 0 {
		randomBytes64 := q.xoshiro256PlusPlus()
		var tail [8]byte
		binary.LittleEndian.PutUint64(tail[:], randomBytes64)
		copy(data, tail[:])
	}
}

func (q *QuicheRandom) insecureRandUint64() uint64 {
	return q.xoshiro256PlusPlus()
}
