// Copyright 2020 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_path_validator.cc in NaiveProxy v154.0.8037.49-5.

package core

const maxPathValidationRetries = 2

type pathValidator struct {
	conn        *quicConnection
	path        *pathValidationContext
	retryTimer  quicChromeAlarm
	retryCount  int
	probingData [1 + maxPathValidationRetries]pathFrameBuffer
}

func (v *pathValidator) initialize(conn *quicConnection) {
	v.conn = conn
	v.retryTimer = conn.alarmFactory.createAlarm(v.onRetryTimeout)
}

func (v *pathValidator) onPathResponse(data pathFrameBuffer, reader *chromiumPacketReader) {
	if !v.hasPendingPathValidation() {
		return
	}
	if reader != v.path.reader {
		return
	}
	// A new host socket can reuse a previously probed local port. Only
	// match challenges issued during this validation.
	for i := 0; i <= v.retryCount; i++ {
		if v.probingData[i] == data {
			v.path.validated = true
			// Dispatch the result before parsing the next frame. A Go Write
			// still holding the challenge buffer must complete or time out.
			if !v.path.challengeWritePending() {
				v.conn.visitor.onPathValidationSuccess(v.releaseContext())
			}
			return
		}
	}
}

func (v *pathValidator) startPathValidation(path *pathValidationContext) {
	if v.path != nil {
		v.resetPathValidation()
	}
	v.path = path
	v.sendPathChallengeAndSetAlarm()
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
	path := v.path
	v.path = nil
	v.conn.visitor.onPathValidationFailure(path)
	v.resetPathValidation()
}

func (v *pathValidator) hasPendingPathValidation() bool {
	return v.path != nil
}

func (v *pathValidator) releaseContext() *pathValidationContext {
	path := v.path
	v.resetPathValidation()
	return path
}

func (v *pathValidator) generatePathChallengePayload() (pathFrameBuffer, error) {
	payload := &v.probingData[v.retryCount]
	err := v.conn.packetCreator.random.randBytes(payload[:])
	return *payload, err
}

func (v *pathValidator) onRetryTimeout() {
	v.retryCount++
	if v.retryCount > maxPathValidationRetries {
		v.cancelPathValidation()
		return
	}
	v.sendPathChallengeAndSetAlarm()
}

func (v *pathValidator) sendPathChallengeAndSetAlarm() {
	payload, err := v.generatePathChallengePayload()
	if err != nil || !v.conn.sendPathChallenge(v.path, payload) {
		v.cancelPathValidation()
		return
	}
	v.retryTimer.set(v.conn.getRetryTimeout(v.path.writer))
}
