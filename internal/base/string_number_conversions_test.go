package base

import (
	"math"
	"strconv"
	"testing"
)

func TestStringToIntValueOnFailure(t *testing.T) {
	for _, tc := range []struct {
		input string
		value int
		valid bool
	}{
		{"", 0, false}, {"+", 0, false}, {"-", 0, false},
		{"+0042", 42, true}, {"-0", 0, true}, {"12x34", 12, false}, {"--1", 0, false},
		{"0x20", 0, false}, {"  -37", -37, false}, {"\t\r\n\v\f+16", 16, false},
		{"123 ", 123, false}, {"\u00a012", 0, false}, {"198\x00", 198, false},
		{"2147483647", math.MaxInt32, true}, {"2147483648", math.MaxInt32, false},
		{"-2147483648", math.MinInt32, true}, {"-2147483649", math.MinInt32, false},
		{"999999999999999999999", math.MaxInt32, false}, {"-9999999999999999", math.MinInt32, false},
	} {
		if got, ok := StringToInt(tc.input); got != tc.value || ok != tc.valid {
			t.Errorf("%q got %d,%v want %d,%v", tc.input, got, ok, tc.value, tc.valid)
		}
	}
}

func TestStringToUintValueOnFailure(t *testing.T) {
	for _, tc := range []struct {
		input string
		value uint32
		valid bool
	}{
		{"", 0, false}, {"+", 0, false}, {"-0", 0, false}, {"-1", 0, false}, {" -37", 0, false},
		{"000", 0, true}, {"+0042", 42, true}, {" 42", 42, false}, {"42x", 42, false}, {"12\x003", 12, false},
		{"4294967295", math.MaxUint32, true}, {"+4294967295", math.MaxUint32, true},
		{"4294967296", math.MaxUint32, false}, {"99999999999999999999", math.MaxUint32, false},
	} {
		if got, ok := StringToUint(tc.input); got != tc.value || ok != tc.valid {
			t.Errorf("%q got %d,%v want %d,%v", tc.input, got, ok, tc.value, tc.valid)
		}
	}
}

func TestStringToInt64SignedBoundaries(t *testing.T) {
	for _, tc := range []struct {
		input string
		value int64
		valid bool
	}{
		{"9223372036854775807", math.MaxInt64, true}, {"9223372036854775808", math.MaxInt64, false},
		{"-9223372036854775808", math.MinInt64, true}, {"-9223372036854775809", math.MinInt64, false},
		{"+4294967296", 4294967296, true}, {" 123", 123, false}, {"42e9", 42, false},
	} {
		if got, ok := StringToInt64(tc.input); got != tc.value || ok != tc.valid {
			t.Errorf("%q got %d,%v want %d,%v", tc.input, got, ok, tc.value, tc.valid)
		}
	}
}

func TestNumberToString(t *testing.T) {
	for _, v := range []int{math.MinInt, -125, -1, 0, 8, 909, 65535, math.MaxInt} {
		if got := NumberToString(v); got != strconv.Itoa(v) {
			t.Errorf("NumberToString(%d) = %q", v, got)
		}
	}
	if got := NumberToString(uint32(math.MaxUint32)); got != "4294967295" {
		t.Errorf("max unsigned component = %q", got)
	}
}

func TestAppendHexEncodedByte(t *testing.T) {
	var buf [4]byte
	for _, tc := range []struct {
		b            byte
		upper, lower string
	}{
		{0, "%00", "%00"}, {0x0f, "%0F", "%0f"}, {0xa2, "%A2", "%a2"}, {0xfe, "%FE", "%fe"},
	} {
		buf[0] = '%'
		if s := string(AppendHexEncodedByte(tc.b, buf[:1], true)); s != tc.upper {
			t.Errorf("uppercase %02x = %q", tc.b, s)
		}
		if s := string(AppendHexEncodedByte(tc.b, buf[:1], false)); s != tc.lower {
			t.Errorf("lowercase %02x = %q", tc.b, s)
		}
	}
}
