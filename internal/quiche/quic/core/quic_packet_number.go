// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_packet_number.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "strconv"

// QuicPacketNumber arithmetic uses uint64 in Go. The sentinel is the same
// as QuicPacketNumber::UninitializedPacketNumber.
const noPacketNumber uint64 = ^uint64(0)

func updateMaxPacketNumber(number *uint64, newValue uint64) {
	if newValue == noPacketNumber {
		return
	}
	if *number == noPacketNumber {
		*number = newValue
	} else if newValue > *number {
		*number = newValue
	}
}

func packetNumberToString(number uint64) string {
	if number == noPacketNumber {
		return "uninitialized"
	}
	return strconv.FormatUint(number, 10)
}
