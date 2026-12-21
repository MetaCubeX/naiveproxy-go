// Copyright 2020 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_path_validator.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"bytes"
	"time"
)

const maxPathValidationRetries = 2

type pathValidator struct {
	conn        *quicConnection
	path        *pathValidationContext
	retryTimer  quicChromeAlarm
	retryCount  int
	probingData [1 + maxPathValidationRetries][8]byte
}

func newPathValidator(conn *quicConnection) pathValidator {
	return pathValidator{
		conn:       conn,
		retryTimer: conn.alarmFactory.createAlarm(conn.visitor.onPathValidationRetry),
	}
}

func (v *pathValidator) onPathResponse(data []byte, reader *chromiumPacketReader) {
	if v.path == nil || reader != v.path.reader {
		return
	}
	for i := 0; i <= v.retryCount; i++ {
		if bytes.Equal(v.probingData[i][:], data) {
			v.path.validated = true
			v.path.responsePacket = v.conn.lastReceivedPacketInfo.packetNumber
			// Dispatch the result before parsing the next frame. A Go Write
			// still holding the challenge buffer must complete or time out.
			if !v.path.challengeWritePending() {
				v.conn.visitor.onPathValidationSuccess(v.path, v.conn.lastReceivedPacketInfo.now)
			}
			return
		}
	}
}

func (v *pathValidator) startPathValidation(path *pathValidationContext, now time.Time) {
	if v.path != nil {
		v.cancelPathValidation()
	}
	v.path = path
	v.sendPathChallengeAndSetAlarm(now)
}

func (v *pathValidator) resetPathValidation() {
	v.path = nil
	v.retryTimer.cancel()
	v.retryCount = 0
}

func (v *pathValidator) cancelPathValidation() {
	if v.path == nil {
		return
	}
	v.conn.onPathValidationFailureAtClient(v.path)
	v.resetPathValidation()
}

func (v *pathValidator) onRetryTimeout(now time.Time) {
	v.retryCount++
	if v.retryCount > maxPathValidationRetries {
		v.cancelPathValidation()
		return
	}
	v.sendPathChallengeAndSetAlarm(now)
}

func (v *pathValidator) sendPathChallengeAndSetAlarm(now time.Time) {
	payload := v.probingData[v.retryCount][:]
	if err := v.conn.packetCreator.random.randBytes(payload); err != nil || !v.conn.sendPathChallenge(v.path, payload, now) {
		v.cancelPathValidation()
		return
	}
	// GetRetryTimeout uses three initial RTTs for a non-default writer.
	v.retryTimer.set(now.Add(3 * initialRTT))
}
