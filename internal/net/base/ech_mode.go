// Copyright 2026 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/ech_mode.h in NaiveProxy v154.0.8037.49-5.

package base

// EchMode is the per-host policy. NaiveProxy defaults to opportunistic.
type EchMode uint8

const (
	EchDisabled EchMode = iota
	EchOpportunistic
	EchStrict
)
