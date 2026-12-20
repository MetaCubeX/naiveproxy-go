package common

import (
	"math"
	"testing"
)

func TestSimpleAtoiWidths(t *testing.T) {
	for _, tc := range []struct {
		text string
		want int64
		ok   bool
	}{
		{"", 0, false}, {" \r\n\v", 0, false}, {"+", 0, false}, {"- 1", 0, false},
		{" -0 ", 0, true}, {"+0034 ", 34, true}, {"12\x003", 12, false}, {"-3X", -3, false},
		{"0x34", 0, false}, {" \f-42\t\v\n", -42, true}, {"1\u00a0", 1, false},
		{"9223372036854775807", math.MaxInt64, true}, {"9223372036854775808", math.MaxInt64, false},
		{"-9223372036854775808", math.MinInt64, true}, {"-9223372036854775809", math.MinInt64, false},
		{"999999999999999999999", math.MaxInt64, false}, {"-999999999999999999999", math.MinInt64, false},
	} {
		got := int64(1337)
		if ok := SimpleAtoi(tc.text, &got); ok != tc.ok || got != tc.want {
			t.Errorf("%q got %d,%t want %d,%t", tc.text, got, ok, tc.want, tc.ok)
		}
	}
	for _, tc := range []struct {
		text string
		want int32
		ok   bool
	}{
		{"2147483647", math.MaxInt32, true}, {"2147483648", math.MaxInt32, false},
		{"-2147483648", math.MinInt32, true}, {"-2147483649", math.MinInt32, false},
		{" 200 \r", 200, true}, {"-54s", -54, false},
	} {
		got := int32(1337)
		if ok := SimpleAtoi(tc.text, &got); ok != tc.ok || got != tc.want {
			t.Errorf("%q got %d,%t want %d,%t", tc.text, got, ok, tc.want, tc.ok)
		}
	}
	for _, tc := range []struct {
		text string
		want uint64
		ok   bool
	}{
		{"-0", 0, false}, {"-1", 0, false}, {"  +42 ", 42, true}, {"43X", 43, false},
		{"18446744073709551615", math.MaxUint64, true}, {"18446744073709551616", math.MaxUint64, false},
		{"999999999999999999999", math.MaxUint64, false},
	} {
		got := uint64(1337)
		if ok := SimpleAtoi(tc.text, &got); ok != tc.ok || got != tc.want {
			t.Errorf("%q got %d,%t want %d,%t", tc.text, got, ok, tc.want, tc.ok)
		}
	}
}
