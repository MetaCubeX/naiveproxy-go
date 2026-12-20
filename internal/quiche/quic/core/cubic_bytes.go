// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/cubic_bytes.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"math"
	"time"
)

const (
	cubeScale                 = 40
	cubeCongestionWindowScale = 410
	cubeFactor                = (1 << cubeScale) / cubeCongestionWindowScale / defaultTCPMSS
	defaultCubicBackoffFactor = float32(0.7)
	betaLastMax               = float32(0.85)
	defaultNumConnections     = 2
)

type cubicBytes struct {
	numConnections               int32
	epoch                        time.Time
	lastMaxCongestionWindow      uint64
	ackedBytesCount              uint64
	estimatedTCPCongestionWindow uint64
	originPointCongestionWindow  uint64
	timeToOriginPoint            uint32
	lastTargetCongestionWindow   uint64
}

func newCubicBytes() cubicBytes {
	c := cubicBytes{numConnections: defaultNumConnections}
	c.resetCubicState()
	return c
}

func (c *cubicBytes) alpha() float32 {
	beta := c.beta()
	return float32(3*c.numConnections*c.numConnections) * (1 - beta) / (1 + beta)
}

func (c *cubicBytes) beta() float32 {
	return (float32(c.numConnections-1) + defaultCubicBackoffFactor) / float32(c.numConnections)
}

func (c *cubicBytes) betaLastMax() float32 {
	return (float32(c.numConnections-1) + betaLastMax) / float32(c.numConnections)
}

func (c *cubicBytes) resetCubicState() {
	c.epoch = time.Time{}
	c.lastMaxCongestionWindow = 0
	c.ackedBytesCount = 0
	c.estimatedTCPCongestionWindow = 0
	c.originPointCongestionWindow = 0
	c.timeToOriginPoint = 0
	c.lastTargetCongestionWindow = 0
}

func (c *cubicBytes) onApplicationLimited() {
	c.epoch = time.Time{}
}

func (c *cubicBytes) congestionWindowAfterPacketLoss(currentCongestionWindow uint64) uint64 {
	if currentCongestionWindow+defaultTCPMSS < c.lastMaxCongestionWindow {
		c.lastMaxCongestionWindow = uint64(int32(c.betaLastMax() * float32(currentCongestionWindow)))
	} else {
		c.lastMaxCongestionWindow = currentCongestionWindow
	}

	c.epoch = time.Time{}
	return uint64(int32(float32(currentCongestionWindow) * c.beta()))
}

func (c *cubicBytes) congestionWindowAfterAck(ackedBytes, currentCongestionWindow uint64, delayMin time.Duration, eventTime time.Time) uint64 {
	c.ackedBytesCount += ackedBytes

	if c.epoch.IsZero() {
		c.epoch = eventTime
		c.ackedBytesCount = ackedBytes
		c.estimatedTCPCongestionWindow = currentCongestionWindow
		if c.lastMaxCongestionWindow <= currentCongestionWindow {
			c.timeToOriginPoint = 0
			c.originPointCongestionWindow = currentCongestionWindow
		} else {
			c.timeToOriginPoint = uint32(math.Cbrt(float64(cubeFactor * (c.lastMaxCongestionWindow - currentCongestionWindow))))
			c.originPointCongestionWindow = c.lastMaxCongestionWindow
		}
	}

	// Time in 1/1024 second units from the start of the epoch.
	elapsedTime := (eventTime.Add(delayMin).Sub(c.epoch).Microseconds() << 10) / numMicrosPerSecond
	difference := int64(c.timeToOriginPoint) - elapsedTime
	if difference < 0 {
		difference = -difference
	}
	offset := uint64(difference)
	deltaCongestionWindow := (cubeCongestionWindowScale * offset * offset * offset * defaultTCPMSS) >> cubeScale

	addDelta := elapsedTime > int64(c.timeToOriginPoint)
	var targetCongestionWindow uint64
	if addDelta {
		targetCongestionWindow = c.originPointCongestionWindow + deltaCongestionWindow
	} else {
		targetCongestionWindow = c.originPointCongestionWindow - deltaCongestionWindow
	}
	targetCongestionWindow = minBytes(targetCongestionWindow, currentCongestionWindow+c.ackedBytesCount/2)

	// The C++ compound assignment rounds the entire sum to float before
	// converting back to a byte count.
	c.estimatedTCPCongestionWindow = uint64(float32(c.estimatedTCPCongestionWindow) +
		float32(c.ackedBytesCount)*(c.alpha()*defaultTCPMSS)/float32(c.estimatedTCPCongestionWindow))
	c.ackedBytesCount = 0
	c.lastTargetCongestionWindow = targetCongestionWindow
	if targetCongestionWindow < c.estimatedTCPCongestionWindow {
		targetCongestionWindow = c.estimatedTCPCongestionWindow
	}

	return targetCongestionWindow
}
