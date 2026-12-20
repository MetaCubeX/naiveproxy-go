// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/prr_sender.cc in NaiveProxy v154.0.8037.49-5.

package core

// PRR uses kMaxSegmentSize, equal to kDefaultTCPMSS in quic_constants.h.
type prrSender struct {
	bytesSentSinceLoss      uint64
	bytesDeliveredSinceLoss uint64
	ackCountSinceLoss       uint
	bytesInFlightBeforeLoss uint64
}

func (p *prrSender) onPacketSent(sentBytes uint64) {
	p.bytesSentSinceLoss += sentBytes
}

func (p *prrSender) onPacketLost(priorInFlight uint64) {
	p.bytesSentSinceLoss = 0
	p.bytesInFlightBeforeLoss = priorInFlight
	p.bytesDeliveredSinceLoss = 0
	p.ackCountSinceLoss = 0
}

func (p *prrSender) onPacketAcked(ackedBytes uint64) {
	p.bytesDeliveredSinceLoss += ackedBytes
	p.ackCountSinceLoss++
}

func (p *prrSender) canSend(congestionWindow, bytesInFlight, slowStartThreshold uint64) bool {
	if p.bytesSentSinceLoss == 0 || bytesInFlight < defaultTCPMSS {
		return true
	}

	// PRR-SSRB when the available window exceeds the data in flight.
	if congestionWindow > bytesInFlight {
		if p.bytesDeliveredSinceLoss+uint64(p.ackCountSinceLoss)*defaultTCPMSS <= p.bytesSentSinceLoss {
			return false
		}
		return true
	}

	if p.bytesDeliveredSinceLoss*slowStartThreshold > p.bytesSentSinceLoss*p.bytesInFlightBeforeLoss {
		return true
	}
	return false
}
