// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_ping_manager.cc in NaiveProxy v154.0.8037.49-5.

package core

import "time"

// The proxy leaves retransmittable-on-wire timeout disabled. Only
// keep-alive contributes a deadline in this client.
type pingManager struct {
	delegate          *quicConnection
	keepAliveTimeout  time.Duration
	keepAliveDeadline time.Time
	alarm             time.Time
}

func (p *pingManager) setAlarm(now time.Time, shouldKeepAlive bool) {
	p.updateDeadlines(now, shouldKeepAlive)
	if p.keepAliveDeadline.IsZero() {
		p.alarm = time.Time{}
		return
	}
	updateAlarm(&p.alarm, p.keepAliveDeadline, time.Second)
}

func (p *pingManager) onAlarm(writer *chromiumPacketWriter, dst []byte, now time.Time) error {
	if p.keepAliveDeadline.IsZero() {
		return nil
	}
	p.keepAliveDeadline = time.Time{}
	return p.delegate.onKeepAliveTimeout(writer, dst, now)
}

func (p *pingManager) stop() {
	p.alarm = time.Time{}
	p.keepAliveDeadline = time.Time{}
}

func (p *pingManager) setKeepAliveTimeout(keepAliveTimeout time.Duration) {
	p.keepAliveTimeout = keepAliveTimeout
}

func (p *pingManager) updateDeadlines(now time.Time, shouldKeepAlive bool) {
	p.keepAliveDeadline = time.Time{}
	if !shouldKeepAlive {
		return
	}
	p.keepAliveDeadline = now.Add(p.keepAliveTimeout)
}
