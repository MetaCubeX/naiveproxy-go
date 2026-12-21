// Copyright (c) 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_transmission_info.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// Frames are immutable, owned descriptors. A connected client UDP
// endpoint does not supply or send ECN marks.
type transmissionInfo struct {
	retransmittableFrames []frameRecord
	sentTime              time.Time
	bytesSent             uint16
	encryptionLevel       encryptionLevel
	transmissionType      transmissionType
	inFlight              bool
	state                 sentPacketState
	hasCryptoHandshake    bool
	hasAckFrequency       bool
	firstSentAfterLoss    uint64
	largestAcked          uint64
}

func newTransmissionInfo(level encryptionLevel, typ transmissionType, sentTime time.Time, bytesSent uint16, hasCryptoHandshake, hasAckFrequency bool) transmissionInfo {
	return transmissionInfo{
		sentTime:           sentTime,
		bytesSent:          bytesSent,
		encryptionLevel:    level,
		transmissionType:   typ,
		state:              outstanding,
		hasCryptoHandshake: hasCryptoHandshake,
		hasAckFrequency:    hasAckFrequency,
		firstSentAfterLoss: noPacketNumber,
		largestAcked:       noPacketNumber,
	}
}
