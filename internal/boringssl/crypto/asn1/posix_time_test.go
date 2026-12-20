package asn1

import (
	"math"
	"testing"
)

func TestLimits(t *testing.T) {
	for _, tc := range []struct {
		sec int64
		tm  TM
	}{
		{minPosixTime, TM{-1900, 0, 1, 0, 0, 0}},
		{-1, TM{69, 11, 31, 23, 59, 59}},
		{0, TM{70, 0, 1, 0, 0, 0}},
		{951782400, TM{100, 1, 29, 0, 0, 0}},
		{2147483647, TM{138, 0, 19, 3, 14, 7}},
		{maxPosixTime, TM{8099, 11, 31, 23, 59, 59}},
	} {
		var out TM
		var sec int64
		var n int32
		if GMTime(tc.sec, &out) != &out || out != tc.tm || !TimeGM(&out, &sec) || sec != tc.sec {
			t.Fatalf("failed %v, got %v %d", tc, out, sec)
		}
		if TimeGM32(&out, &n) != (tc.sec <= math.MaxInt32 && tc.sec >= math.MinInt32) {
			t.Fatal("32 bit time overflow")
		}
	}
	for _, v := range []int64{math.MinInt64, minPosixTime - 1, maxPosixTime + 1, math.MaxInt64} {
		out := TM{Year: 40}
		if GMTime(v, &out) != nil || out.Year != 40 {
			t.Fatal("invalid time")
		}
	}
}
func TestAdjustment(t *testing.T) {
	a := TM{100, 1, 29, 23, 59, 59}
	b := a
	if !GMTimeAdj(&b, 1, 1) || b != (TM{100, 2, 2, 0, 0, 0}) {
		t.Fatal(b)
	}
	var d, s int32
	if !GMTimeDiff(&d, &s, &b, &a) || d != -1 || s != -1 {
		t.Fatal(d, s)
	}
	if GMTimeAdj(&b, 0, math.MaxInt64) || GMTimeAdj(&b, math.MaxInt32, 0) {
		t.Fatal("overflow")
	}
	min := TM{-1900, 0, 1, 0, 0, 0}
	if GMTimeAdj(&min, 0, math.MinInt64) || GMTimeAdj(&min, 0, -1) {
		t.Fatal("underflow")
	}
	for _, invalid := range []TM{{0, 1, 29, 0, 0, 0}, {123, 3, 31, 0, 0, 0}, {123, 0, 1, 23, 59, 60}, {123, 12, 1, 0, 0, 0}, {123, -1, 1, 0, 0, 0}} {
		if GMTimeAdj(&invalid, 0, 0) || GMTimeDiff(&d, &s, &a, &invalid) {
			t.Fatal(invalid)
		}
	}
}
func TestGregorianCycle(t *testing.T) {
	for sec := int64(minPosixTime); sec < minPosixTime+146097*86400; sec += 86400 {
		var tm TM
		var back int64
		if !PosixToTM(sec, &tm) || !TMToPosix(&tm, &back) || back != sec {
			t.Fatal(sec, tm, back)
		}
	}
}
