//go:build !unix && !windows && !wasm

package base

// Chromium has no native error table for this platform.
func mapErrno(error) (NetError, bool) { return OK, false }
