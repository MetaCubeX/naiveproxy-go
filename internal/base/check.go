// Copyright 2020 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/check.h and base/check_op.h in NaiveProxy v154.0.8037.49-5.

package base

// Check enforces a Chromium CHECK. The caller supplies a diagnostic because
// Go cannot stringify the condition like the C++ macro.
func Check(condition bool, message string) {
	if !condition {
		panic(message)
	}
}
