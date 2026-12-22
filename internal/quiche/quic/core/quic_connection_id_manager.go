// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection_id_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

type connectionIDData struct {
	connectionID        connectionID
	sequenceNumber      uint64
	statelessResetToken [statelessResetTokenLength]byte
}

// A slice index serves as the iterator. A miss returns end().
func findConnectionIDData(cidDataVector []connectionIDData, cid connectionID) int {
	for i := range cidDataVector {
		if cid == cidDataVector[i].connectionID {
			return i
		}
	}
	return len(cidDataVector)
}

type peerIssuedConnectionIDManager struct {
	clock                                quicClock
	activeConnectionIDLimit              uint
	retireConnectionIDAlarm              quicChromeAlarm
	activeConnectionIDData               []connectionIDData
	unusedConnectionIDData               []connectionIDData
	toBeRetiredConnectionIDData          []connectionIDData
	recentNewConnectionIDSequenceNumbers intervalSet
	maxNewConnectionIDFrameRetirePriorTo uint64
}

func (m *peerIssuedConnectionIDManager) initialize(server connectionID, limit uint, clock quicClock, factory quicChromiumAlarmFactory, onAlarm func()) {
	m.clock = clock
	m.activeConnectionIDLimit = limit
	m.retireConnectionIDAlarm = factory.createAlarm(onAlarm)
	m.activeConnectionIDData = append(m.activeConnectionIDData, connectionIDData{connectionID: server, sequenceNumber: 0})
	m.recentNewConnectionIDSequenceNumbers.add(0, 1)
}

func (m *peerIssuedConnectionIDManager) isConnectionIDNew(frame *newConnectionIDFrame) bool {
	if findConnectionIDData(m.activeConnectionIDData, frame.connectionID) != len(m.activeConnectionIDData) {
		return false
	}
	if findConnectionIDData(m.unusedConnectionIDData, frame.connectionID) != len(m.unusedConnectionIDData) {
		return false
	}
	if findConnectionIDData(m.toBeRetiredConnectionIDData, frame.connectionID) != len(m.toBeRetiredConnectionIDData) {
		return false
	}
	return true
}

func (m *peerIssuedConnectionIDManager) prepareToRetireConnectionIDPriorTo(retirePriorTo uint64, cidDataVector []connectionIDData) []connectionIDData {
	keep := cidDataVector[:0]
	for _, cidData := range cidDataVector {
		if cidData.sequenceNumber >= retirePriorTo {
			keep = append(keep, cidData)
		} else {
			m.toBeRetiredConnectionIDData = append(m.toBeRetiredConnectionIDData, cidData)
			if !m.retireConnectionIDAlarm.isSet() {
				m.retireConnectionIDAlarm.set(m.clock.approximateNow())
			}
		}
	}
	// vector::erase releases the discarded IDs.
	for i := len(keep); i < len(cidDataVector); i++ {
		cidDataVector[i] = connectionIDData{}
	}
	return keep
}

func (m *peerIssuedConnectionIDManager) onNewConnectionIDFrame(frame newConnectionIDFrame) (code QuicErrorCode, errorDetail string, isDuplicateFrame bool) {
	if m.recentNewConnectionIDSequenceNumbers.contains(frame.sequenceNumber) {
		return qNoError, "", true
	}
	if !m.isConnectionIDNew(&frame) {
		return qProtocolViolation, "Received a NEW_CONNECTION_ID frame that reuses a previously seen Id.", false
	}
	m.recentNewConnectionIDSequenceNumbers.addOptimizedForAppend(frame.sequenceNumber, frame.sequenceNumber+1)
	if len(m.recentNewConnectionIDSequenceNumbers) > maxConnectionIDSequenceIntervals {
		return qProtocolViolation, "Too many disjoint connection Id sequence number intervals.", false
	}

	if frame.sequenceNumber < m.maxNewConnectionIDFrameRetirePriorTo {
		m.toBeRetiredConnectionIDData = append(m.toBeRetiredConnectionIDData,
			connectionIDData{frame.connectionID, frame.sequenceNumber, frame.statelessResetToken})
		if !m.retireConnectionIDAlarm.isSet() {
			m.retireConnectionIDAlarm.set(m.clock.approximateNow())
		}
		return qNoError, "", false
	}
	if frame.retirePriorTo > m.maxNewConnectionIDFrameRetirePriorTo {
		m.maxNewConnectionIDFrameRetirePriorTo = frame.retirePriorTo
		m.activeConnectionIDData = m.prepareToRetireConnectionIDPriorTo(frame.retirePriorTo, m.activeConnectionIDData)
		m.unusedConnectionIDData = m.prepareToRetireConnectionIDPriorTo(frame.retirePriorTo, m.unusedConnectionIDData)
	}

	if uint(len(m.activeConnectionIDData)+len(m.unusedConnectionIDData)) >= m.activeConnectionIDLimit {
		return qConnectionIDLimitError, "Peer provides more connection IDs than the limit.", false
	}
	m.unusedConnectionIDData = append(m.unusedConnectionIDData,
		connectionIDData{frame.connectionID, frame.sequenceNumber, frame.statelessResetToken})
	return qNoError, "", false
}

func (m *peerIssuedConnectionIDManager) consumeOneUnusedConnectionID() *connectionIDData {
	if len(m.unusedConnectionIDData) == 0 {
		return nil
	}
	last := len(m.unusedConnectionIDData) - 1
	m.activeConnectionIDData = append(m.activeConnectionIDData, m.unusedConnectionIDData[last])
	m.unusedConnectionIDData[last] = connectionIDData{}
	m.unusedConnectionIDData = m.unusedConnectionIDData[:last]
	return &m.activeConnectionIDData[len(m.activeConnectionIDData)-1]
}

func (m *peerIssuedConnectionIDManager) prepareToRetireActiveConnectionID(cid connectionID) {
	it := findConnectionIDData(m.activeConnectionIDData, cid)
	if it == len(m.activeConnectionIDData) {
		return
	}
	m.toBeRetiredConnectionIDData = append(m.toBeRetiredConnectionIDData, m.activeConnectionIDData[it])
	copy(m.activeConnectionIDData[it:], m.activeConnectionIDData[it+1:])
	last := len(m.activeConnectionIDData) - 1
	m.activeConnectionIDData[last] = connectionIDData{}
	m.activeConnectionIDData = m.activeConnectionIDData[:last]
	if !m.retireConnectionIDAlarm.isSet() {
		m.retireConnectionIDAlarm.set(m.clock.approximateNow())
	}
}

func (m *peerIssuedConnectionIDManager) maybeRetireUnusedConnectionIDs(activeConnectionIDsOnPath []connectionID) {
	var cidsToRetire []connectionID
	for _, cidData := range m.activeConnectionIDData {
		found := false
		for _, cid := range activeConnectionIDsOnPath {
			if cid == cidData.connectionID {
				found = true
				break
			}
		}
		if !found {
			cidsToRetire = append(cidsToRetire, cidData.connectionID)
		}
	}
	for _, cid := range cidsToRetire {
		m.prepareToRetireActiveConnectionID(cid)
	}
}

func (m *peerIssuedConnectionIDManager) isConnectionIDActive(cid connectionID) bool {
	return findConnectionIDData(m.activeConnectionIDData, cid) != len(m.activeConnectionIDData)
}

func (m *peerIssuedConnectionIDManager) consumeToBeRetiredConnectionIDSequenceNumbers() []uint64 {
	result := make([]uint64, 0, len(m.toBeRetiredConnectionIDData))
	for i, data := range m.toBeRetiredConnectionIDData {
		result = append(result, data.sequenceNumber)
		m.toBeRetiredConnectionIDData[i] = connectionIDData{}
	}
	m.toBeRetiredConnectionIDData = m.toBeRetiredConnectionIDData[:0]
	return result
}

func (m *peerIssuedConnectionIDManager) replaceConnectionID(oldConnectionID, newConnectionID connectionID) {
	it1 := findConnectionIDData(m.activeConnectionIDData, oldConnectionID)
	if it1 != len(m.activeConnectionIDData) {
		m.activeConnectionIDData[it1].connectionID = newConnectionID
		return
	}
	it2 := findConnectionIDData(m.toBeRetiredConnectionIDData, oldConnectionID)
	if it2 != len(m.toBeRetiredConnectionIDData) {
		m.toBeRetiredConnectionIDData[it2].connectionID = newConnectionID
	}
}
