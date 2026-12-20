// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection_id_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

type connectionIDData struct {
	connectionID        connectionID
	sequenceNumber      uint64
	statelessResetToken [statelessResetTokenLength]byte
}

func findConnectionIDData(ids []connectionIDData, cid connectionID) *connectionIDData {
	for i := range ids {
		if ids[i].connectionID == cid {
			return &ids[i]
		}
	}
	return nil
}

type peerIssuedConnectionIDManager struct {
	limit                    uint
	retireConnectionIDAlarm  quicChromeAlarm
	active, unused, retiring []connectionIDData
	recent                   intervalSet
	retirePrior              uint64
}

func (m *peerIssuedConnectionIDManager) initialize(server connectionID, limit uint, factory quicChromiumAlarmFactory, onAlarm func()) {
	m.retireConnectionIDAlarm = factory.createAlarm(onAlarm)
	m.limit = limit
	m.active = append(m.active, connectionIDData{connectionID: server, sequenceNumber: 0})
	m.recent.add(0, 1)
}

func (m *peerIssuedConnectionIDManager) isConnectionIDNew(cid connectionID) bool {
	if findConnectionIDData(m.active, cid) != nil {
		return false
	}
	if findConnectionIDData(m.unused, cid) != nil {
		return false
	}
	if findConnectionIDData(m.retiring, cid) != nil {
		return false
	}
	return true
}

func (m *peerIssuedConnectionIDManager) prepareToRetireConnectionIDPriorTo(retirePriorTo uint64, ids []connectionIDData) []connectionIDData {
	keep := ids[:0]
	for _, data := range ids {
		if data.sequenceNumber >= retirePriorTo {
			keep = append(keep, data)
		} else {
			m.retiring = append(m.retiring, data)
			if !m.retireConnectionIDAlarm.isSet() {
				m.retireConnectionIDAlarm.set(time.Now())
			}
		}
	}
	// vector::erase releases the discarded IDs.
	for i := len(keep); i < len(ids); i++ {
		ids[i] = connectionIDData{}
	}
	return keep
}

func (m *peerIssuedConnectionIDManager) onNewConnectionIDFrame(f newConnectionIDFrame) (duplicate bool, err error) {
	if m.recent.contains(f.sequenceNumber) {
		return true, nil
	}
	if !m.isConnectionIDNew(f.connectionID) {
		return false, newConnectionCloseFrame(qProtocolViolation, 0, "Received a NEW_CONNECTION_ID frame that reuses a previously seen Id.", fNewConnectionID)
	}
	m.recent.addOptimizedForAppend(f.sequenceNumber, f.sequenceNumber+1)
	if len(m.recent) > maxConnectionIDSequenceIntervals {
		return false, newConnectionCloseFrame(qProtocolViolation, 0, "Too many disjoint connection Id sequence number intervals.", fNewConnectionID)
	}

	if f.sequenceNumber < m.retirePrior {
		m.retiring = append(m.retiring, connectionIDData{f.connectionID, f.sequenceNumber, f.statelessResetToken})
		if !m.retireConnectionIDAlarm.isSet() {
			m.retireConnectionIDAlarm.set(time.Now())
		}
		return false, nil
	}
	if f.retirePriorTo > m.retirePrior {
		m.retirePrior = f.retirePriorTo
		m.active = m.prepareToRetireConnectionIDPriorTo(f.retirePriorTo, m.active)
		m.unused = m.prepareToRetireConnectionIDPriorTo(f.retirePriorTo, m.unused)
	}

	if uint(len(m.active)+len(m.unused)) >= m.limit {
		return false, newConnectionCloseFrame(qConnectionIDLimitError, 0, "Peer provides more connection IDs than the limit.", fNewConnectionID)
	}
	m.unused = append(m.unused, connectionIDData{f.connectionID, f.sequenceNumber, f.statelessResetToken})
	return false, nil
}

func (m *peerIssuedConnectionIDManager) consumeOneUnusedConnectionID() *connectionIDData {
	if len(m.unused) == 0 {
		return nil
	}
	last := len(m.unused) - 1
	m.active = append(m.active, m.unused[last])
	m.unused[last] = connectionIDData{}
	m.unused = m.unused[:last]
	return &m.active[len(m.active)-1]
}

func (m *peerIssuedConnectionIDManager) prepareToRetireActiveConnectionID(cid connectionID) {
	for i := range m.active {
		if m.active[i].connectionID != cid {
			continue
		}
		m.retiring = append(m.retiring, m.active[i])
		copy(m.active[i:], m.active[i+1:])
		last := len(m.active) - 1
		m.active[last] = connectionIDData{}
		m.active = m.active[:last]
		if !m.retireConnectionIDAlarm.isSet() {
			m.retireConnectionIDAlarm.set(time.Now())
		}
		return
	}
}

func (m *peerIssuedConnectionIDManager) maybeRetireUnusedConnectionIDs(onPath []connectionID) {
	var cidsToRetire []connectionID
	for _, data := range m.active {
		found := false
		for _, cid := range onPath {
			if cid == data.connectionID {
				found = true
				break
			}
		}
		if !found {
			cidsToRetire = append(cidsToRetire, data.connectionID)
		}
	}
	for _, cid := range cidsToRetire {
		m.prepareToRetireActiveConnectionID(cid)
	}
}

func (m *peerIssuedConnectionIDManager) isConnectionIDActive(cid connectionID) bool {
	return findConnectionIDData(m.active, cid) != nil
}

func (m *peerIssuedConnectionIDManager) consumeToBeRetiredConnectionIDSequenceNumbers() []uint64 {
	result := make([]uint64, 0, len(m.retiring))
	for i, data := range m.retiring {
		result = append(result, data.sequenceNumber)
		m.retiring[i] = connectionIDData{}
	}
	m.retiring = m.retiring[:0]
	return result
}

func (m *peerIssuedConnectionIDManager) replaceConnectionID(oldID, newID connectionID) {
	if prior := findConnectionIDData(m.active, oldID); prior != nil {
		prior.connectionID = newID
		return
	}
	if prior := findConnectionIDData(m.retiring, oldID); prior != nil {
		prior.connectionID = newID
	}
}
