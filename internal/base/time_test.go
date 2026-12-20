package base

import (
	"testing"
	"time"
)

func TestTimeTicksResolution(t *testing.T) {
	for _, tt := range []struct{ ns, us int64 }{
		{-1001, -1}, {-999, 0}, {0, 0}, {1, 0}, {999, 0}, {1000, 1},
		{1001, 1}, {1999, 1}, {2000, 2}, {1<<63 - 1, 9223372036854775}, {-1 << 63, -9223372036854775},
	} {
		if got := Nanoseconds(tt.ns); got != time.Duration(tt.us)*time.Microsecond {
			t.Fatalf("Nanoseconds(%d) = %v, want %d us", tt.ns, got, tt.us)
		}
	}
	if Nanoseconds(1001)-Nanoseconds(999) != time.Microsecond {
		t.Fatal("lost tick across boundary")
	}
	last := TimeTicksNow()
	for i := 0; i < 256; i++ {
		now := TimeTicksNow()
		if now.Before(last) || now.Sub(timeTicksOrigin)%time.Microsecond != 0 {
			t.Fatal("invalid monotonic tick", last, now)
		}
		last = now
	}
	if t0 := TimeNow(); t0 != t0.Truncate(time.Microsecond) {
		t.Fatal("wall clock has a monotonic or sub-microsecond component", t0)
	}
}
