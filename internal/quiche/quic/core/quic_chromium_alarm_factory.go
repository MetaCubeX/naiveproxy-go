// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_chromium_alarm_factory.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"time"

	"github.com/metacubex/naiveproxy-go/internal/base"
)

// QuicChromeAlarm uses the session's default runner for its OneShotTimer.
type quicChromeAlarm struct {
	runner   *base.SingleThreadTaskRunner
	timer    base.OneShotTimer
	deadline time.Time
	delegate func()
}

func (a *quicChromeAlarm) setImpl() {
	delayUS := time.Until(a.deadline).Microseconds()
	a.timer.Start(a.runner, time.Duration(delayUS)*time.Microsecond, a.onAlarm)
}

func (a *quicChromeAlarm) cancelImpl() {
	a.timer.Stop()
}

func (a *quicChromeAlarm) onAlarm() {
	// The task clock and transport clock can round at different points.
	if time.Now().Before(a.deadline) {
		a.setImpl()
		return
	}
	a.fire()
}

type quicChromiumAlarmFactory struct {
	taskRunner *base.SingleThreadTaskRunner
}

func (f quicChromiumAlarmFactory) createAlarm(delegate func()) quicChromeAlarm {
	return quicChromeAlarm{runner: f.taskRunner, delegate: delegate}
}
