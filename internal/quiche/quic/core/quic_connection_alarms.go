// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection_alarms.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// QuicAlarmSlot determines the order of alarms with equal deadlines.
// Inactive client features contribute no deadlines.
type alarmSlot uint8

const (
	sendSlot alarmSlot = iota
	ackSlot
	retransmissionSlot
	_ // kMtuDiscovery
	processUndecryptablePacketsSlot
	discardPreviousOneRTTKeysSlot
	_ // kDiscardZeroRttDecryptionKeys
	_ // kMultiPortProbing
	idleNetworkDetectorSlot
	networkBlackholeDetectorSlot
	pingSlot
	alarmSlotCount
)

// Both underlying alarms invoke FireAlarms. An immediate wake-up leaves
// an existing later task in its original position on the sequence.
type alarmMultiplexer struct {
	deadlines                      [alarmSlotCount]time.Time
	nowAlarm, laterAlarm           quicChromeAlarm
	connection                     *quicConnection
	deferUpdatesOfUnderlyingAlarms bool
	permanentlyCancelled           bool
}

func (m *alarmMultiplexer) initialize(connection *quicConnection, factory quicChromiumAlarmFactory) {
	fireAlarms := m.fireAlarms
	*m = alarmMultiplexer{
		nowAlarm:   factory.createAlarm(fireAlarms),
		laterAlarm: factory.createAlarm(fireAlarms),
		connection: connection,
	}
}

func (m *alarmMultiplexer) set(slot alarmSlot, newDeadline time.Time) {
	if m.permanentlyCancelled {
		return
	}
	m.deadlines[slot] = newDeadline
	m.maybeRescheduleUnderlyingAlarms()
}

func (m *alarmMultiplexer) update(slot alarmSlot, newDeadline time.Time, granularity time.Duration) {
	if m.permanentlyCancelled {
		return
	}
	if newDeadline.IsZero() {
		m.cancel(slot)
		return
	}
	if newDeadline.Sub(m.deadlines[slot]).Abs().Microseconds() < granularity.Microseconds() {
		return
	}
	m.deadlines[slot] = newDeadline
	m.maybeRescheduleUnderlyingAlarms()
}

func (m *alarmMultiplexer) cancel(slot alarmSlot) {
	m.deadlines[slot] = time.Time{}
	m.maybeRescheduleUnderlyingAlarms()
}

func (m *alarmMultiplexer) deferUnderlyingAlarmScheduling() {
	m.deferUpdatesOfUnderlyingAlarms = true
}

func (m *alarmMultiplexer) resumeUnderlyingAlarmScheduling() {
	m.deferUpdatesOfUnderlyingAlarms = false
	m.rescheduleUnderlyingAlarms()
}

func (m *alarmMultiplexer) maybeRescheduleUnderlyingAlarms() {
	if m.deferUpdatesOfUnderlyingAlarms || m.permanentlyCancelled {
		return
	}
	m.rescheduleUnderlyingAlarms()
}

func (m *alarmMultiplexer) fireAlarms() {
	if m.permanentlyCancelled {
		return
	}
	now := m.connection.clock.approximateNow()
	var slots [alarmSlotCount]alarmSlot
	scheduled := slots[:0]
	for slotNumber, deadline := range m.deadlines {
		if expired(deadline, now) {
			scheduled = append(scheduled, alarmSlot(slotNumber))
		}
	}
	// Small, fixed array. Preserve slot order for equal deadlines.
	for i := 1; i < len(scheduled); i++ {
		for j := i; j > 0 && m.deadlines[scheduled[j]].Before(m.deadlines[scheduled[j-1]]); j-- {
			scheduled[j], scheduled[j-1] = scheduled[j-1], scheduled[j]
		}
	}
	for _, slot := range scheduled {
		m.fire(slot)
	}
	m.maybeRescheduleUnderlyingAlarms()
}

// quic_multiplexer_alarm_granularity_us applies to the underlying alarm,
// separately from the granularity used to update an individual slot.
const multiplexerAlarmGranularity = 1000 * time.Microsecond

func (m *alarmMultiplexer) rescheduleUnderlyingAlarms() {
	if m.permanentlyCancelled {
		return
	}
	now := m.connection.clock.approximateNow()
	scheduleNow := false
	var laterAlarmDeadline time.Time
	for _, deadline := range m.deadlines {
		if deadline.IsZero() {
			continue
		}
		if !deadline.After(now) {
			scheduleNow = true
		} else {
			laterAlarmDeadline = earlier(laterAlarmDeadline, deadline)
		}
	}
	if scheduleNow && !m.nowAlarm.isSet() {
		m.nowAlarm.set(now)
	}
	if !scheduleNow && m.nowAlarm.isSet() {
		m.nowAlarm.cancel()
	}
	if !laterAlarmDeadline.IsZero() {
		m.laterAlarm.update(laterAlarmDeadline, multiplexerAlarmGranularity)
	} else {
		m.laterAlarm.cancel()
	}
}

func (m *alarmMultiplexer) fire(slot alarmSlot) {
	// An earlier callback can cancel this slot or close the connection.
	if m.deadlines[slot].IsZero() {
		return
	}
	m.deadlines[slot] = time.Time{}
	conn := m.connection
	switch slot {
	case ackSlot:
		conn.onAckAlarm()
	case retransmissionSlot:
		conn.onRetransmissionAlarm()
	case sendSlot:
		conn.onSendAlarm()
	case processUndecryptablePacketsSlot:
		conn.onProcessUndecryptablePacketsAlarm()
	case discardPreviousOneRTTKeysSlot:
		conn.onDiscardPreviousOneRTTKeysAlarm()
	case idleNetworkDetectorSlot:
		conn.onIdleDetectorAlarm()
	case networkBlackholeDetectorSlot:
		conn.onNetworkBlackholeDetectorAlarm()
	case pingSlot:
		conn.onPingAlarm()
	}
}

func (m *alarmMultiplexer) cancelAllAlarms() {
	m.permanentlyCancelled = true
	m.deadlines = [alarmSlotCount]time.Time{}
	m.nowAlarm.permanentCancel()
	m.laterAlarm.permanentCancel()
}

// alarmProxy is QuicAlarmProxy. The multiplexer owns each deadline.
type alarmProxy struct {
	multiplexer *alarmMultiplexer
	slot        alarmSlot
}

func (a alarmProxy) isSet() bool                  { return !a.deadline().IsZero() }
func (a alarmProxy) deadline() time.Time          { return a.multiplexer.deadlines[a.slot] }
func (a alarmProxy) isPermanentlyCancelled() bool { return a.multiplexer.permanentlyCancelled }
func (a alarmProxy) set(deadline time.Time)       { a.multiplexer.set(a.slot, deadline) }
func (a alarmProxy) update(deadline time.Time, granularity time.Duration) {
	a.multiplexer.update(a.slot, deadline, granularity)
}
func (a alarmProxy) cancel() { a.multiplexer.cancel(a.slot) }

// QuicAlarmProxy::PermanentCancel is empty. Only CancelAllAlarms can
// permanently cancel slots in the shared multiplexer.
func (a alarmProxy) permanentCancel() {}
