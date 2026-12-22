// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Copyright (c) 2016 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_constants.{cc,h} in NaiveProxy v154.0.8037.49-5.

package core

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

const (
	numMillisPerSecond = 1000
	numMicrosPerMilli  = 1000
	numMicrosPerSecond = numMicrosPerMilli * numMillisPerSecond
)

const (
	DefaultMaxPacketSize                    = 1250
	maxV6PacketSize                         = 1452
	maxV4PacketSize                         = 1472
	maxIncomingPacketSize                   = maxV4PacketSize
	maxOutgoingPacketSize                   = maxV6PacketSize
	maxAcceptedDatagramFrameSize            = 65536
	defaultMaxPacketSizeTransportParam      = 65527
	defaultTCPMSS                           = 1460
	minPacketSizeForVersionNegotiation      = 1200
	initialCongestionWindow                 = 32
	maxInitialCongestionWindow              = 200
	minInitialCongestionWindow              = 10
	minimumFlowControlSendWindow            = 16 * 1024
	streamReceiveWindowLimit                = 64 * 1024 * 1024
	sessionReceiveWindowLimit               = 128 * 1024 * 1024
	defaultMaxStreamsPerConnection          = 100
	quicVersionSize                         = 4
	minNumOfActiveConnectionIDs             = 2
	retryIntegrityTagLength                 = 16
	defaultUnackedPacketsInitialCapacity    = 64
	defaultPeerDelayedAckTime               = 25 * time.Millisecond
	defaultMinAckDelayTime                  = 5 * time.Millisecond
	defaultAckDelayExponent                 = 3
	minTailLossProbeTimeout                 = 10 * time.Millisecond
	initialIdleTimeout                      = 5 * time.Second
	maximumIdleTimeout                      = 10 * time.Minute
	maxTimeForCryptoHandshake               = 10 * time.Second
	defaultMaxUndecryptablePackets          = 10
	PingTimeout                             = 15 * time.Second
	firstPTOSRTTMultiplier                  = 1.5
	ptoRTTVarMultiplier                     = 2
	minRetransmissionTime                   = 200 * time.Millisecond
	uFloat16ExponentBits                    = 5
	uFloat16MaxExponent                     = (1 << uFloat16ExponentBits) - 2
	uFloat16MantissaBits                    = 16 - uFloat16ExponentBits
	uFloat16MantissaEffectiveBits           = uFloat16MantissaBits + 1
	uFloat16MaxValue                        = ((1 << uFloat16MantissaEffectiveBits) - 1) << uFloat16MaxExponent
	maxPacketGap                            = 5000
	maxConnectionIDSequenceIntervals        = 20
	maxNumRandomPaddingBytes                = 256
	streamSendBufferSliceSize               = 4 * 1024
	maxStreamLength                         = (1 << 62) - 1
	maxVarInt                               = common.VarInt62MaxValue
	maxQuicStreamID                         = 0xffffffff
	maxQuicStreamCount                      = 0xffffffff
	packetHeaderTypeSize                    = 1
	connectionIDLengthSize                  = 1
	maxNewTokenTokenLength                  = 0xffff
	initialRTT                              = 100 * time.Millisecond
	defaultPacketReorderingThreshold        = 3
	defaultIETFLossDelayShift               = 3
	defaultRetransmittablePacketsBeforeAck  = 2
	maxRetransmittablePacketsBeforeAck      = 10
	minReceivedBeforeAckDecimation          = 100
	maxConsecutiveNonRetransmittablePackets = 19
	alarmGranularity                        = time.Millisecond
	maxNumConnectionIDsInUse                = 10
)

const firstSendingPacketNumber = 1

func getDefaultDelayedAckTimeMS() int64 {
	// quic_default_delayed_ack_time_ms cannot exceed half the minimum RTO.
	const defaultDelayedAckTimeMS = 25
	return min(defaultDelayedAckTimeMS, int64(minRetransmissionTime/time.Millisecond)/2)
}
