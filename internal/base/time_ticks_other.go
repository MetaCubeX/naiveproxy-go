//go:build !linux && !windows

package base

import "time"

// NullTimeTicks treats an unset sample as older than any idle timeout
// where the host does not expose the native clock origin.
func NullTimeTicks() time.Time { return time.Time{} }
