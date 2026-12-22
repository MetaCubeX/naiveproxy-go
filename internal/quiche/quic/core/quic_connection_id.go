// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection_id.{cc,h} in NaiveProxy v154.0.8037.49-5.

package core

import "encoding/hex"

const (
	maxConnectionIDLength            = 20
	defaultConnectionIDLength        = 8
	minimumInitialConnectionIDLength = 8
)

// A connection ID owns its bytes. Go strings preserve embedded zeros, give
// map keys their own randomized hash, and compare by both length and contents.
type connectionID string

type connectionIDIncluded uint8

const (
	connectionIDPresent connectionIDIncluded = 1
	connectionIDAbsent  connectionIDIncluded = 2
)

func (c connectionID) isEmpty() bool { return len(c) == 0 }

func (c connectionID) String() string {
	if c.isEmpty() {
		return "0"
	}
	return hex.EncodeToString([]byte(c))
}

func (c connectionID) less(other connectionID) bool {
	if len(c) < len(other) {
		return true
	}
	if len(c) > len(other) {
		return false
	}
	return c < other
}
