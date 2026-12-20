// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_network_blackhole_detector.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// A larger acknowledged packet may establish a previous MTU even when
// this client does not initiate active MTU discovery.
type networkBlackholeDetector struct {
	delegate                 *quicConnection
	pathDegradingDeadline    time.Time
	blackholeDeadline        time.Time
	pathMTUReductionDeadline time.Time
	alarm                    time.Time
	permanentlyCancelled     bool
}

func (d *networkBlackholeDetector) onAlarm() error {
	nextDeadline := d.getEarliestDeadline()
	if nextDeadline.IsZero() {
		return nil
	}
	if d.pathDegradingDeadline.Equal(nextDeadline) {
		d.pathDegradingDeadline = time.Time{}
		d.delegate.onPathDegradingDetected()
	}
	if d.pathMTUReductionDeadline.Equal(nextDeadline) {
		d.pathMTUReductionDeadline = time.Time{}
		d.delegate.onPathMTUReductionDetected()
	}
	if d.blackholeDeadline.Equal(nextDeadline) {
		d.blackholeDeadline = time.Time{}
		if err := d.delegate.onBlackholeDetected(); err != nil {
			return err
		}
	}
	d.updateAlarm()
	return nil
}

func (d *networkBlackholeDetector) stopDetection(permanent bool) {
	if permanent {
		d.permanentlyCancelled = true
	}
	d.alarm = time.Time{}
	d.pathDegradingDeadline = time.Time{}
	d.blackholeDeadline = time.Time{}
	d.pathMTUReductionDeadline = time.Time{}
}

func (d *networkBlackholeDetector) restartDetection(pathDegradingDeadline, blackholeDeadline, pathMTUReductionDeadline time.Time) {
	d.pathDegradingDeadline = pathDegradingDeadline
	d.blackholeDeadline = blackholeDeadline
	d.pathMTUReductionDeadline = pathMTUReductionDeadline
	d.updateAlarm()
}

func (d *networkBlackholeDetector) getEarliestDeadline() time.Time {
	var result time.Time
	for _, t := range [...]time.Time{d.pathDegradingDeadline, d.blackholeDeadline, d.pathMTUReductionDeadline} {
		if t.IsZero() {
			continue
		}
		if result.IsZero() || t.Before(result) {
			result = t
		}
	}
	return result
}

func (d *networkBlackholeDetector) updateAlarm() {
	if d.permanentlyCancelled {
		return
	}
	updateAlarm(&d.alarm, d.getEarliestDeadline(), alarmGranularity)
}

func (d *networkBlackholeDetector) isDetectionInProgress() bool { return !d.alarm.IsZero() }
