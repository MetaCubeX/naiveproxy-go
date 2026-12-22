// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_connection_stats.h in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// The client keeps connection counters on the session's event loop. The
// packet manager and congestion controller update this same object.
type quicConnectionStats struct {
	bytesSent, packetsSent                                         uint64
	packetsDiscarded                                               uint64
	bytesReceived, packetsReceived                                 uint64
	packetsProcessed, streamBytesReceived                          uint64
	bytesRetransmitted, packetsRetransmitted                       uint64
	bytesSpuriouslyRetransmitted, packetsSpuriouslyRetransmitted   uint64
	packetsLost, packetSpuriouslyDetectedLost                      uint64
	totalLossDetectionResponseTime                                 float32
	slowstartPacketsSent, slowstartPacketsLost, slowstartBytesLost uint64
	packetsDropped                                                 uint64
	undecryptablePacketsReceivedBeforeHandshakeComplete            uint64
	cryptoRetransmitCount, lossTimeoutCount, ptoCount              uint32
	minRTTUS, SRTTUS                                               int64
	egressMTU, maxEgressMTU, ingressMTU                            uint64
	EstimatedBandwidth                                             bandwidth
	packetsReordered, maxSequenceReordering                        uint64
	maxTimeReorderingUS                                            int64
	sentPacketsMaxSequenceReordering                               uint64
	sentPacketsNumBorderlineTimeReorderings                        uint64
	tcpLossEvents                                                  uint32
	start, handshakeCompletionTime                                 time.Time
	blockedFramesReceived, blockedFramesSent                       uint32
	numConnectivityProbingReceived, numPathResponseReceived        uint32
	numClientProbingAttempts                                       uint32
	numStatelessResetsOnAlternatePath                              uint32
	serverPreferredAddressValidated                                bool
	retryPacketProcessed                                           bool
	numCoalescedPacketsReceived, numCoalescedPacketsProcessed      uint64
	firstDecryptedPacket                                           uint64
	maxConsecutiveRTOWithForwardProgress                           uint32
	keyUpdateCount                                                 uint32
	numFailedAuthenticationPacketsReceived                         uint64
	numAckFramesSentWithECN                                        uint64
	pingFramesSent                                                 uint32
	numRetireConnectionIDSent                                      uint32
	numPathDegrading, numForwardProgressAfterPathDegrading         uint32
	numTotalPendingStreams                                         uint32
	applicationDataAcked                                           uint64
}
