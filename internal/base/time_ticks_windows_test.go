//go:build windows

package base

import (
	"testing"
	"time"
)

func TestQPCValueToTimeDelta(t *testing.T) {
	for _, tt := range []struct{ value, hz, want int64 }{
		{1, 10000000, 0}, {10, 10000000, 1}, {12345678, 10000000, 1234567},
		{0x8637BD05AF7 - 1, 10000000, (0x8637BD05AF7 - 1) / 10},
		{0x8637BD05AF7, 10000000, 0x8637BD05AF7 / 10},
		{1<<53 + 17, 10000000, (1<<53 + 17) / 10},
	} {
		if got := qpcValueToTimeDelta(tt.value, tt.hz); got != time.Duration(tt.want)*time.Microsecond {
			t.Errorf("QPC %d at %d Hz: %v, want %d us", tt.value, tt.hz, got, tt.want)
		}
	}
}
