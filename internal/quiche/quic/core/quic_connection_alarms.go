// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection_alarms.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// QuicAlarmMultiplexer::Update preserves the original alarm if the
// requested adjustment is smaller than this slot's granularity.
func updateAlarm(deadline *time.Time, next time.Time, granularity time.Duration) {
	if next.IsZero() {
		*deadline = time.Time{}
		return
	}
	if next.Sub(*deadline).Abs() < granularity {
		return
	}
	*deadline = next
}

// Expired alarms are ordered by deadline and then by the order in
// QuicAlarmSlot. Inactive client features contribute no deadlines.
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

func (conn *quicConnection) alarmDeadlines() [alarmSlotCount]time.Time {
	return [alarmSlotCount]time.Time{
		sendSlot:                        conn.sendAlarm,
		ackSlot:                         conn.ackAlarm,
		retransmissionSlot:              conn.retransmissionAlarm,
		processUndecryptablePacketsSlot: conn.processUndecryptablePacketsAlarm,
		discardPreviousOneRTTKeysSlot:   conn.discardPreviousOneRTTKeysAlarm,
		idleNetworkDetectorSlot:         conn.idleNetworkDetector.alarm,
		networkBlackholeDetectorSlot:    conn.blackholeDetector.alarm,
		pingSlot:                        conn.pingManager.alarm,
	}
}

// QuicAlarmMultiplexer keeps the two platform deadlines independent.
// Session.run waits for the earlier of the two on a single Go timer.
type alarmMultiplexer struct {
	nowAlarm, laterAlarm time.Time
}

// The underlying alarm uses quic_multiplexer_alarm_granularity_us,
// separate from the granularity used to update an individual slot.
const multiplexerAlarmGranularity = 1000 * time.Microsecond

func (m *alarmMultiplexer) rescheduleUnderlyingAlarms(now time.Time, deadlines [alarmSlotCount]time.Time) time.Time {
	scheduleNow := false
	var laterDeadline time.Time
	for _, deadline := range deadlines {
		if deadline.IsZero() {
			continue
		}
		if !deadline.After(now) {
			scheduleNow = true
		} else {
			laterDeadline = earlier(laterDeadline, deadline)
		}
	}
	if scheduleNow && m.nowAlarm.IsZero() {
		m.nowAlarm = now
	}
	if !scheduleNow {
		m.nowAlarm = time.Time{}
	}
	updateAlarm(&m.laterAlarm, laterDeadline, multiplexerAlarmGranularity)
	return earlier(m.nowAlarm, m.laterAlarm)
}

// QuicAlarm::Fire clears the firing alarm before invoking the delegate.
// A retained deadline may fire early, in which case FireAlarms finds no
// expired slots and the next reschedule arms the remaining delay.
func (m *alarmMultiplexer) fire(now time.Time) bool {
	if expired(m.nowAlarm, now) {
		m.nowAlarm = time.Time{}
		return true
	}
	if expired(m.laterAlarm, now) {
		m.laterAlarm = time.Time{}
		return true
	}
	return false
}

func (conn *quicConnection) nextAlarmForWriter(alarms *alarmMultiplexer, now time.Time, writeBlocked bool, retryAt time.Time) time.Time {
	deadlines := conn.alarmDeadlines()
	if writeBlocked {
		// QuicConnection::OnCanWrite sends any overdue ACKs after the
		// writer unblocks. An expired ACK or pacing deadline must not
		// spin the protocol loop during an ENOBUFS backoff.
		deadlines[sendSlot], deadlines[ackSlot] = time.Time{}, time.Time{}
	}
	at := alarms.rescheduleUnderlyingAlarms(now, deadlines)
	at = earlier(at, conn.peerIssuedCIDManager.retireConnectionIDAlarm)
	if writeBlocked {
		return earlier(at, retryAt)
	}
	return at
}

// QuicAlarmMultiplexer::FireAlarms collects expired slots, then invokes
// their callbacks in deadline order. An earlier callback can cancel a later
// slot, e.g. a loss timeout can remove the last in-flight packet.
func (conn *quicConnection) fireAlarms(now time.Time, writer *chromiumPacketWriter, dst []byte) error {
	if conn.err != nil {
		return nil
	}
	deadlines := conn.alarmDeadlines()
	var scheduled [alarmSlotCount]alarmSlot
	n := 0
	for slot := alarmSlot(0); slot < alarmSlotCount; slot++ {
		if !expired(deadlines[slot], now) {
			continue
		}
		i := n
		for i > 0 && deadlines[slot].Before(deadlines[scheduled[i-1]]) {
			scheduled[i] = scheduled[i-1]
			i--
		}
		scheduled[i] = slot
		n++
	}
	for _, slot := range scheduled[:n] {
		if err := conn.fireAlarm(slot, now, writer, dst); err != nil {
			return err
		}
	}
	return nil
}

func (conn *quicConnection) fireAlarm(slot alarmSlot, now time.Time, writer *chromiumPacketWriter, dst []byte) error {
	if conn.alarmDeadlines()[slot].IsZero() {
		return nil
	}
	switch slot {
	case sendSlot:
		conn.sendAlarm = time.Time{}
		return conn.writeIfNotBlocked(writer, dst, now)
	case ackSlot:
		conn.ackAlarm = time.Time{}
		if writer == nil || writer.isWriteBlocked() {
			// OnCanWrite consults the outstanding ACK timeout when the
			// writer completes, even though the alarm itself has fired.
			return nil
		}
		return conn.onAckAlarm(writer, dst, now)
	case retransmissionSlot:
		conn.retransmissionAlarm = time.Time{}
		return conn.onRetransmissionAlarm(writer, dst, now)
	case processUndecryptablePacketsSlot:
		return conn.onProcessUndecryptablePacketsAlarm(writer, dst, now)
	case discardPreviousOneRTTKeysSlot:
		conn.discardPreviousOneRTTKeysAlarm = time.Time{}
		conn.onDiscardPreviousOneRTTKeysAlarm()
	case idleNetworkDetectorSlot:
		conn.idleNetworkDetector.alarm = time.Time{}
		return conn.idleNetworkDetector.onAlarm(now)
	case networkBlackholeDetectorSlot:
		conn.blackholeDetector.alarm = time.Time{}
		return conn.blackholeDetector.onAlarm()
	case pingSlot:
		conn.pingManager.alarm = time.Time{}
		return conn.pingManager.onAlarm(writer, dst, now)
	}
	return nil
}

func (conn *quicConnection) firePendingAlarms(now time.Time, alarms *alarmMultiplexer) error {
	// RetirePeerIssuedConnectionIdAlarm runs outside the multiplexer.
	if expired(conn.peerIssuedCIDManager.retireConnectionIDAlarm, now) {
		conn.onPeerIssuedConnectionIDRetired()
	}
	if alarms.fire(now) {
		return conn.fireAlarms(now, conn.writer, conn.writer.buffer[:])
	}
	return nil
}
