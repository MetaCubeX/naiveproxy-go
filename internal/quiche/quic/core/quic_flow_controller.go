// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_flow_controller.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"time"
)

const sessionFlowControlMultiplier float32 = 1.5

// QuicFlowController tracks the offsets of one stream or the connection.
// Session owns both the connection and its sent-packet manager in this port.
type flowController struct {
	session                    *Session
	id                         uint32
	isConnectionFlowController bool

	bytesSent        uint64
	sendWindowOffset uint64

	bytesConsumed             uint64
	highestReceivedByteOffset uint64
	receiveWindowOffset       uint64
	receiveWindowSize         uint64
	receiveWindowSizeLimit    uint64
	autoTuneReceiveWindow     bool
	sessionFlowController     *flowController

	lastBlockedSendWindowOffset uint64
	prevWindowUpdateTime        time.Time
}

func newFlowController(session *Session, id uint32, isConnectionFlowController bool,
	sendWindowOffset, receiveWindowOffset, receiveWindowSizeLimit uint64,
	shouldAutoTuneReceiveWindow bool, sessionFlowController *flowController) flowController {
	return flowController{
		session:                    session,
		id:                         id,
		isConnectionFlowController: isConnectionFlowController,
		sendWindowOffset:           sendWindowOffset,
		receiveWindowOffset:        receiveWindowOffset,
		receiveWindowSize:          receiveWindowOffset,
		receiveWindowSizeLimit:     receiveWindowSizeLimit,
		autoTuneReceiveWindow:      shouldAutoTuneReceiveWindow,
		sessionFlowController:      sessionFlowController,
	}
}

func (c *flowController) addBytesConsumed(bytesConsumed uint64) {
	c.bytesConsumed += bytesConsumed
	c.maybeSendWindowUpdate()
}

func (c *flowController) updateHighestReceivedOffset(newOffset uint64) bool {
	if newOffset <= c.highestReceivedByteOffset {
		return false
	}
	c.highestReceivedByteOffset = newOffset
	return true
}

func (c *flowController) addBytesSent(bytesSent uint64) {
	if c.bytesSent+bytesSent > c.sendWindowOffset {
		c.bytesSent = c.sendWindowOffset
		c.session.closeConnection(qFlowControlSentTooMuchData, fmt.Sprintf("%dbytes over send window offset", c.sendWindowOffset-(c.bytesSent+bytesSent)), sendConnectionClosePacket)
		return
	}
	c.bytesSent += bytesSent
}

func (c *flowController) flowControlViolation() bool {
	return c.highestReceivedByteOffset > c.receiveWindowOffset
}

func (c *flowController) maybeIncreaseMaxWindowSize() {
	now := c.session.clock.approximateNow()
	prev := c.prevWindowUpdateTime
	c.prevWindowUpdateTime = now
	if prev.IsZero() {
		return
	}

	if !c.autoTuneReceiveWindow {
		return
	}

	rtt := c.session.sentPacketManager.rttStats.smoothedRTT
	if rtt == 0 {
		return
	}

	sinceLast := now.Sub(prev)
	twoRTT := 2 * rtt
	if sinceLast >= twoRTT {
		return
	}

	oldWindow := c.receiveWindowSize
	c.increaseWindowSize()
	if c.receiveWindowSize > oldWindow {
		if c.sessionFlowController != nil {
			c.sessionFlowController.ensureWindowAtLeast(
				uint64(sessionFlowControlMultiplier * float32(c.receiveWindowSize)))
		}
	}
}

func (c *flowController) increaseWindowSize() {
	c.receiveWindowSize *= 2
	c.receiveWindowSize = min(c.receiveWindowSize, c.receiveWindowSizeLimit)
}

func (c *flowController) windowUpdateThreshold() uint64 {
	return c.receiveWindowSize / 2
}

func (c *flowController) maybeSendWindowUpdate() {
	if !c.session.connected() {
		return
	}

	availableWindow := c.receiveWindowOffset - c.bytesConsumed
	threshold := c.windowUpdateThreshold()

	if c.prevWindowUpdateTime.IsZero() {
		// Treat the initial window as a window update.
		c.prevWindowUpdateTime = c.session.clock.approximateNow()
	}

	if availableWindow >= threshold {
		return
	}

	c.maybeIncreaseMaxWindowSize()
	c.updateReceiveWindowOffsetAndSendWindowUpdate(availableWindow)
}

func (c *flowController) updateReceiveWindowOffsetAndSendWindowUpdate(availableWindow uint64) {
	c.receiveWindowOffset += c.receiveWindowSize - availableWindow
	c.sendWindowUpdate()
}

func (c *flowController) maybeSendBlocked() {
	if c.sendWindowSize() != 0 || c.lastBlockedSendWindowOffset >= c.sendWindowOffset {
		return
	}
	c.lastBlockedSendWindowOffset = c.sendWindowOffset
	c.session.sendBlocked(c.id, c.lastBlockedSendWindowOffset)
}

func (c *flowController) updateSendWindowOffset(newSendWindowOffset uint64) bool {
	if newSendWindowOffset <= c.sendWindowOffset {
		return false
	}

	wasPreviouslyBlocked := c.isBlocked()
	c.sendWindowOffset = newSendWindowOffset
	return wasPreviouslyBlocked
}

func (c *flowController) ensureWindowAtLeast(windowSize uint64) {
	if c.receiveWindowSize >= windowSize {
		return
	}

	availableWindow := c.receiveWindowOffset - c.bytesConsumed
	c.increaseWindowSize()
	c.updateReceiveWindowOffsetAndSendWindowUpdate(availableWindow)
}

func (c *flowController) isBlocked() bool {
	return c.sendWindowSize() == 0
}

func (c *flowController) sendWindowSize() uint64 {
	if c.bytesSent > c.sendWindowOffset {
		return 0
	}
	return c.sendWindowOffset - c.bytesSent
}

func (c *flowController) sendWindowUpdate() {
	id := c.id
	if c.isConnectionFlowController {
		id = getInvalidStreamID()
	}
	c.session.sendWindowUpdate(id, c.receiveWindowOffset)
}
