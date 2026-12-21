// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_idle_network_detector.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// This client does not negotiate shorter timeouts for sent packets
// or enable the optional memory-reduction alarm.
type idleNetworkDetector struct {
	delegate                            *quicConnection
	startTime                           time.Time
	handshakeTimeout                    time.Duration
	timeOfLastReceivedPacket            time.Time
	timeOfFirstPacketSentAfterReceiving time.Time
	idleNetworkTimeout                  time.Duration
	alarm                               alarmProxy
	stopped                             bool
}

func newIdleNetworkDetector(delegate *quicConnection, now time.Time) idleNetworkDetector {
	return idleNetworkDetector{
		delegate:                 delegate,
		startTime:                now,
		handshakeTimeout:         infiniteDuration,
		timeOfLastReceivedPacket: now,
		idleNetworkTimeout:       infiniteDuration,
		alarm:                    alarmProxy{&delegate.alarms, idleNetworkDetectorSlot},
	}
}

func (d *idleNetworkDetector) onAlarm(now time.Time) error {
	if d.handshakeTimeout == infiniteDuration {
		return d.delegate.onIdleNetworkDetected(now)
	}
	if d.idleNetworkTimeout == infiniteDuration {
		return d.delegate.onHandshakeTimeout(now)
	}
	if d.lastNetworkActivityTime().Add(d.idleNetworkTimeout).After(d.startTime.Add(d.handshakeTimeout)) {
		return d.delegate.onHandshakeTimeout(now)
	}
	return d.delegate.onIdleNetworkDetected(now)
}

func (d *idleNetworkDetector) setTimeouts(handshakeTimeout, idleNetworkTimeout time.Duration) {
	d.handshakeTimeout = handshakeTimeout
	d.idleNetworkTimeout = idleNetworkTimeout
	d.setAlarm()
}

func (d *idleNetworkDetector) stopDetection() {
	d.alarm.cancel()
	d.handshakeTimeout = infiniteDuration
	d.idleNetworkTimeout = infiniteDuration
	d.stopped = true
}

func (d *idleNetworkDetector) onPacketSent(now time.Time) {
	if d.timeOfFirstPacketSentAfterReceiving.After(d.timeOfLastReceivedPacket) {
		return
	}
	d.timeOfFirstPacketSentAfterReceiving = later(d.timeOfFirstPacketSentAfterReceiving, now)
	d.setAlarm()
}

func (d *idleNetworkDetector) onPacketReceived(now time.Time) {
	d.timeOfLastReceivedPacket = later(d.timeOfLastReceivedPacket, now)
	d.setAlarm()
}

func (d *idleNetworkDetector) setAlarm() {
	if d.stopped {
		return
	}
	var newDeadline time.Time
	if d.handshakeTimeout != infiniteDuration {
		newDeadline = d.startTime.Add(d.handshakeTimeout)
	}
	if d.idleNetworkTimeout != infiniteDuration {
		idleNetworkDeadline := d.getIdleNetworkDeadline()
		newDeadline = earlier(newDeadline, idleNetworkDeadline)
	}
	d.alarm.update(newDeadline, alarmGranularity)
}

func (d *idleNetworkDetector) getIdleNetworkDeadline() time.Time {
	if d.idleNetworkTimeout == infiniteDuration {
		return time.Time{}
	}
	return d.lastNetworkActivityTime().Add(d.idleNetworkTimeout)
}

func (d *idleNetworkDetector) lastNetworkActivityTime() time.Time {
	return later(d.timeOfLastReceivedPacket, d.timeOfFirstPacketSentAfterReceiving)
}
