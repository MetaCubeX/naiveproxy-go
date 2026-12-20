// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/pacing_sender.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

const (
	initialUnpacedBurst         = 10
	lumpyPacingSize             = 2
	lumpyPacingCwndFraction     = 0.25
	lumpyPacingMinBandwidthKbps = 1200
)

type pacingSender struct {
	sender                  tcpCubicSenderBytes
	maxPacingRate           bandwidth
	burstTokens             uint32
	idealNextPacketSendTime time.Time
	initialBurstSize        uint32
	lumpyTokens             uint32
	pacingLimited           bool
}

func newPacingSender(rtt *rttStats, stats *quicConnectionStats) pacingSender {
	return pacingSender{
		sender:           newTCPCubicSenderBytes(rtt, stats),
		burstTokens:      initialUnpacedBurst,
		initialBurstSize: initialUnpacedBurst,
	}
}

func (p *pacingSender) onCongestionEvent(rttUpdated bool, bytesInFlight uint64, eventTime time.Time, ackedPackets []ackedPacket, lostPackets []lostPacket) {
	if len(lostPackets) != 0 {
		p.burstTokens = 0
	}
	p.sender.onCongestionEvent(rttUpdated, bytesInFlight, eventTime, ackedPackets, lostPackets)
}

func (p *pacingSender) onPacketSent(sentTime time.Time, bytesInFlight, packetNumber, bytes uint64, hasRetransmittableData bool) {
	p.sender.onPacketSent(sentTime, bytesInFlight, packetNumber, bytes, hasRetransmittableData)
	if !hasRetransmittableData {
		return
	}

	// quic_pacing_remove_non_initial_burst is disabled in Chromium.
	if bytesInFlight == 0 && !p.sender.inRecovery() {
		p.burstTokens = uint32(minBytes(uint64(p.initialBurstSize), p.sender.getCongestionWindow()/defaultTCPMSS))
	}
	if p.burstTokens > 0 {
		p.burstTokens--
		p.idealNextPacketSendTime = time.Time{}
		p.pacingLimited = false
		return
	}

	delay := p.pacingRate(bytesInFlight + bytes).transferTime(bytes)
	if !p.pacingLimited || p.lumpyTokens == 0 {
		p.lumpyTokens = uint32(maxBytes(1, minBytes(lumpyPacingSize,
			uint64(float64(p.sender.getCongestionWindow())*lumpyPacingCwndFraction/defaultTCPMSS))))
		if p.sender.bandwidthEstimate() < bandwidthFromKBitsPerSecond(lumpyPacingMinBandwidthKbps) {
			p.lumpyTokens = 1
		}
		if bytesInFlight+bytes >= p.sender.getCongestionWindow() {
			p.lumpyTokens = 1
		}
	}
	p.lumpyTokens--
	if p.pacingLimited {
		p.idealNextPacketSendTime = p.idealNextPacketSendTime.Add(delay)
	} else {
		p.idealNextPacketSendTime = later(p.idealNextPacketSendTime.Add(delay), sentTime.Add(delay))
	}
	p.pacingLimited = p.sender.canSend(bytesInFlight + bytes)
}

func (p *pacingSender) onApplicationLimited() {
	p.pacingLimited = false
}

func (p *pacingSender) setBurstTokens(burstTokens uint32) {
	p.initialBurstSize = burstTokens
	p.burstTokens = uint32(minBytes(uint64(p.initialBurstSize), p.sender.getCongestionWindow()/defaultTCPMSS))
}

func (p *pacingSender) timeUntilSend(now time.Time, bytesInFlight uint64) time.Duration {
	if !p.sender.canSend(bytesInFlight) {
		return infiniteDuration
	}
	if p.burstTokens > 0 || bytesInFlight == 0 || p.lumpyTokens > 0 {
		return 0
	}
	if p.idealNextPacketSendTime.After(now.Add(alarmGranularity)) {
		return p.idealNextPacketSendTime.Sub(now)
	}
	return 0
}

func (p *pacingSender) pacingRate(bytesInFlight uint64) bandwidth {
	if p.maxPacingRate != 0 {
		rate := p.sender.pacingRate(bytesInFlight)
		if p.maxPacingRate < rate {
			return p.maxPacingRate
		}
		return rate
	}
	return p.sender.pacingRate(bytesInFlight)
}
