// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/congestion_control/loss_detection_interface.h in NaiveProxy v154.0.8037.49-5.

package core

// LossDetectionInterface::DetectionStats describes one DetectLosses call.
type lossDetectionStats struct {
	sentPacketsMaxSequenceReordering        uint64
	sentPacketsNumBorderlineTimeReorderings uint64
	totalLossDetectionResponseTime          float32
}
