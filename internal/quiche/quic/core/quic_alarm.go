// Copyright 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_alarm.{h,cc} in NaiveProxy v154.0.8037.49-5.

package core

import "time"

func (a *quicChromeAlarm) set(newDeadline time.Time) {
	if a.isPermanentlyCancelled() {
		return
	}
	a.deadline = newDeadline
	a.setImpl()
}

func (a *quicChromeAlarm) permanentCancel() { a.cancelInternal(true) }
func (a *quicChromeAlarm) cancel()          { a.cancelInternal(false) }

func (a *quicChromeAlarm) cancelInternal(permanent bool) {
	if a.isSet() {
		a.deadline = time.Time{}
		a.cancelImpl()
	}
	if permanent {
		a.delegate = nil
	}
}

func (a *quicChromeAlarm) isPermanentlyCancelled() bool { return a.delegate == nil }

func (a *quicChromeAlarm) update(newDeadline time.Time, granularity time.Duration) {
	if a.isPermanentlyCancelled() {
		return
	}
	if newDeadline.IsZero() {
		a.cancel()
		return
	}
	if newDeadline.Sub(a.deadline).Abs().Microseconds() < granularity.Microseconds() {
		return
	}
	wasSet := a.isSet()
	a.deadline = newDeadline
	if wasSet {
		a.updateImpl()
	} else {
		a.setImpl()
	}
}

func (a *quicChromeAlarm) isSet() bool { return !a.deadline.IsZero() }

func (a *quicChromeAlarm) fire() {
	if !a.isSet() {
		return
	}
	a.deadline = time.Time{}
	if !a.isPermanentlyCancelled() {
		a.delegate()
	}
}

func (a *quicChromeAlarm) updateImpl() {
	newDeadline := a.deadline
	a.deadline = time.Time{}
	a.cancelImpl()
	a.deadline = newDeadline
	a.setImpl()
}
