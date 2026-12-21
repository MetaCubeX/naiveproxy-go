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

func newAlarmMultiplexer(connection *quicConnection, factory quicChromiumAlarmFactory, fireAlarms func()) alarmMultiplexer {
	return alarmMultiplexer{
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
	if newDeadline.Sub(m.deadlines[slot]).Abs() < granularity {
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
	m.maybeRescheduleUnderlyingAlarms()
}

func (m *alarmMultiplexer) maybeRescheduleUnderlyingAlarms() {
	if m.deferUpdatesOfUnderlyingAlarms || m.permanentlyCancelled {
		return
	}
	// The Go socket starts in CryptoConnect. Its first pump schedules
	// the deadlines set by the constructor and Initialize.
	if m.connection == nil || m.connection.writer == nil {
		return
	}
	m.rescheduleUnderlyingAlarms(time.Now(), m.connection.writer.isWriteBlocked())
}

func (m *alarmMultiplexer) fireAlarms(now time.Time) error {
	if m.permanentlyCancelled || m.connection.err != nil {
		return nil
	}
	var slots [alarmSlotCount]alarmSlot
	scheduled := slots[:0]
	for slotNumber, deadline := range m.deadlines {
		if !deadline.IsZero() && !deadline.After(now) {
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
		if err := m.fire(slot, now); err != nil {
			return err
		}
	}
	m.maybeRescheduleUnderlyingAlarms()
	return nil
}

// quic_multiplexer_alarm_granularity_us applies to the underlying alarm,
// separately from the granularity used to update an individual slot.
const multiplexerAlarmGranularity = 1000 * time.Microsecond

func (m *alarmMultiplexer) rescheduleUnderlyingAlarms(now time.Time, writeBlocked bool) {
	if m.permanentlyCancelled {
		return
	}
	scheduleNow := false
	var laterAlarmDeadline time.Time
	for slot, deadline := range m.deadlines {
		if deadline.IsZero() {
			continue
		}
		// A blocked net.Conn owns the outgoing packet. OnCanWrite
		// handles overdue sends and ACKs when that write completes.
		if writeBlocked && (alarmSlot(slot) == sendSlot || alarmSlot(slot) == ackSlot) {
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

func (m *alarmMultiplexer) fire(slot alarmSlot, now time.Time) error {
	// Another callback may have cancelled this slot.
	if m.deadlines[slot].IsZero() {
		return nil
	}
	m.deadlines[slot] = time.Time{}
	conn := m.connection
	switch slot {
	case ackSlot:
		return conn.onAckAlarm(now)
	case retransmissionSlot:
		return conn.onRetransmissionAlarm(now)
	case sendSlot:
		return conn.onSendAlarm(now)
	case processUndecryptablePacketsSlot:
		return conn.onProcessUndecryptablePacketsAlarm(now)
	case discardPreviousOneRTTKeysSlot:
		conn.onDiscardPreviousOneRTTKeysAlarm()
	case idleNetworkDetectorSlot:
		return conn.onIdleDetectorAlarm(now)
	case networkBlackholeDetectorSlot:
		return conn.onNetworkBlackholeDetectorAlarm()
	case pingSlot:
		return conn.onPingAlarm(now)
	}
	return nil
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

func (a alarmProxy) isSet() bool            { return !a.deadline().IsZero() }
func (a alarmProxy) deadline() time.Time    { return a.multiplexer.deadlines[a.slot] }
func (a alarmProxy) set(deadline time.Time) { a.multiplexer.set(a.slot, deadline) }
func (a alarmProxy) update(deadline time.Time, granularity time.Duration) {
	a.multiplexer.update(a.slot, deadline, granularity)
}
func (a alarmProxy) cancel() { a.multiplexer.cancel(a.slot) }
