package common

import (
	"math"
	"testing"
)

func TestStructuredFieldByteSequences(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"x=::", "x=::"},
		{"x=:aA:", "x=:aA==:"},
		{"x=:aA=:", "x=:aA==:"},
		{"x=:aA..:", "x=:aA==:"},
		{"x=:a  A:", "x=:aA==:"},
		{"x=:/+8=:", "x=:/+8=:"},
		{"x=:YWJjZA==:", "x=:YWJjZA==:"},
		{"x=:Y W J j ZA==:", "x=:YWJjZA==:"},
		{"x=:YWJjZGU=:", "x=:YWJjZGU=:"},
		{"x=:YWJjZGVm:", "x=:YWJjZGVm:"},
	} {
		dictionary, ok := ParseDictionary(tc.input)
		if !ok {
			t.Fatalf("failed to parse %q", tc.input)
		}
		got, ok := SerializeDictionary(dictionary)
		if !ok || got != tc.want {
			t.Fatalf("%q: got %q, want %q", tc.input, got, tc.want)
		}
	}
	for _, invalid := range []string{
		"x=:a:", "x=:aA===:", "x=:aA=a:", "x=:aA\x00=:", "x=:YWJjZ:", "x=:YWJj=AAA:",
	} {
		if _, ok := ParseDictionary(invalid); ok {
			t.Fatalf("accepted %q", invalid)
		}
	}
}

func TestBase64InvalidInputDoesNotPublishLength(t *testing.T) {
	var dest [16]byte
	for _, input := range []string{
		"YWJj\x00GVm", "YWJjZ\x00Vm", "YWJjZG\x00m", "YWJjZGV\x00",
		"YWJjZA=", "YWJjZGU..", "YWJjZGVm=",
	} {
		if n, ok := base64UnescapeInternal(input, dest[:], &unBase64); ok || n != 0 {
			t.Errorf("%q returned n=%d, ok=%t", input, n, ok)
		}
	}
}

func TestStructuredFieldByteSequenceTail(t *testing.T) {
	var bytes [256]byte
	for i := range bytes {
		bytes[i] = byte(i)
	}
	for i := 0; i <= len(bytes); i++ {
		binary := ByteSequence(bytes[:i])
		encoded := base64Escape(binary)
		if got, ok := strictBase64Decode(encoded); !ok || got != binary {
			t.Fatalf("round trip of length %d failed", i)
		}
		for j := 0; j < 5 && j <= len(encoded); j++ {
			input := encoded[:j] + " \r\n\t " + encoded[j:]
			if _, ok := strictBase64Decode(input); ok {
				t.Fatal("strict decoder accepted whitespace")
			}
			if got, ok := base64Unescape(input); !ok || got != binary {
				t.Fatalf("length %d whitespace offset %d", i, j)
			}
		}
	}
}

func TestStructuredHeaderClientHints(t *testing.T) {
	members := List{
		NewItemMember("Chromium", Parameters{{Name: "v", Value: "154"}}),
		NewItemMember("A\"B\\", Parameters{{Name: "v", Value: "1"}}),
	}
	want := "\"Chromium\";v=\"154\", \"A\\\"B\\\\\";v=\"1\""
	if got, ok := SerializeList(members); !ok || got != want {
		t.Fatalf("SerializeList = %q, %v; want %q", got, ok, want)
	}
	if got, ok := SerializeItem(false); !ok || got != "?0" {
		t.Fatalf("SerializeItem = %q, %v", got, ok)
	}
	members[1].Params[0].Name = "V"
	if _, ok := SerializeList(members); ok {
		t.Fatal("accepted uppercase parameter")
	}
	if _, ok := SerializeItem("X\n"); ok {
		t.Fatal("accepted newline")
	}
}

func TestSerializeStructuredDecimal(t *testing.T) {
	for _, tc := range []struct {
		value float64
		want  string
	}{
		{math.Copysign(0, -1), "0.0"},
		{0.0005, "0.0"},
		{0.0015, "0.002"},
		{-1.230, "-1.23"},
		{999999999999.999, "999999999999.999"},
	} {
		if got, ok := SerializeItem(tc.value); !ok || got != tc.want {
			t.Errorf("SerializeItem(%g) = %q, %v, want %q", tc.value, got, ok, tc.want)
		}
	}
	for _, value := range []float64{math.Inf(1), math.NaN(), tooLargeDecimal, -tooLargeDecimal} {
		if _, ok := SerializeItem(value); ok {
			t.Errorf("accepted %g", value)
		}
	}
}

func TestStructuredHeaderDictionaryDuplicateKeys(t *testing.T) {
	members, ok := ParseDictionary("u=1, i;v=1;w;v=2, u=7")
	if !ok {
		t.Fatal("parse dictionary")
	}
	if got, ok := SerializeDictionary(members); !ok || got != "u=7, i;v=2;w" {
		t.Fatalf("SerializeDictionary = %q, %v", got, ok)
	}
}
