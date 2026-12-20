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

// The C++ runtime stores xoshiro256++ state per thread. Go sessions migrate
// between threads, so each connection owns its state. All unpredictable
// protocol values, including the initial server ID, still use crypto/rand.
type quicheRandom struct {
	secure io.Reader
	state  [4]uint64
}

func newQuicheRandom(src io.Reader) (*quicheRandom, error) {
	if src == nil {
		src = rand.Reader
	}
	q := &quicheRandom{secure: src}
	for i := range q.state {
		v, err := q.xoshiro256InitializeRNGStateMember()
		if err != nil {
			return nil, err
		}
		q.state[i] = v
	}
	return q, nil
}

func (q *quicheRandom) randBytes(dst []byte) error {
	_, err := io.ReadFull(q.secure, dst)
	return err
}

func (q *quicheRandom) randUint64() (uint64, error) {
	var b [8]byte
	err := q.randBytes(b[:])
	return binary.LittleEndian.Uint64(b[:]), err
}

func (q *quicheRandom) xoshiro256InitializeRNGStateMember() (uint64, error) {
	return q.randUint64()
}

func (q *quicheRandom) xoshiro256PlusPlus() uint64 {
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

func (q *quicheRandom) insecureRandBytes(data []byte) {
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

func (q *quicheRandom) insecureRandUint64() uint64 {
	return q.xoshiro256PlusPlus()
}
