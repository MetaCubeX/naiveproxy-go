//go:build !linux

package embedder_support

import "runtime"

// Only the high-entropy fields need the Linux machine name. The preamble
// always uses the unified platform string and the low-entropy hints.
func unameMachine() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "386":
		return "i686"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}
