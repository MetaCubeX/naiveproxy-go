package common

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math"
	"testing"
)

func TestStructuredDecimalAbseil(t *testing.T) {
	// SHA-256 over the little-endian double bit patterns from
	// absl::SimpleAtod in v154.0.8037.49-5 for the inputs below.
	const digest = "576a0e81cfbf691f47090df63c1f7e988e105bc42bd4f3b969fc1434706ba99c"
	hash := sha256.New()
	var encoded [8]byte
	var zeros, fast, slow int
	for i := uint64(0); i < 8192; i++ {
		whole := i * 761605181 % 1000000000000
		if i < 1024 {
			whole = 0
		} else if i < 2048 {
			whole = 999999999999
		}
		for digits, power := range []uint64{1, 10, 100, 1000} {
			text := fmt.Sprintf("%d.", whole)
			if digits != 0 {
				text += fmt.Sprintf("%0*d", digits, i%power)
			}
			p := newStructuredHeaderParser(text)
			got, ok := p.readNumber().(float64)
			want := float64(whole*power+i%power) / float64(power)
			if !ok || !p.finishParsing() || math.Float64bits(got) != math.Float64bits(want) {
				t.Fatalf("input %q got %v,%t want %v", text, got, ok, want)
			}
			binary.LittleEndian.PutUint64(encoded[:], math.Float64bits(got))
			hash.Write(encoded[:])
			decimal := parseFloat(text)
			mantissa, exponent := whole*power+i%power, -digits
			if mantissa == 0 {
				exponent = 0
			}
			if decimal != (parsedFloat{mantissa, exponent, len(text)}) {
				t.Fatalf("ParseFloat(%q) = %+v", text, decimal)
			}
			v := 1.0
			if handleEdgeCase(decimal, &v) {
				if mantissa != 0 || math.Float64bits(v) != 0 {
					t.Fatalf("HandleEdgeCase(%q) = %g", text, v)
				}
				zeros++
				continue
			}
			if eiselLemire(decimal, &v) {
				if v != want {
					t.Fatalf("EiselLemire(%q) = %g, want %g", text, v, want)
				}
				fast++
			} else {
				slow++
			}
			var fallback float64
			encodeResult(calculateFromParsedDecimal(decimal), &fallback)
			if fallback != want {
				t.Fatalf("fallback input %q got %v want %v", text, fallback, want)
			}
		}
	}
	// Branch counts from HandleEdgeCase<double> and EiselLemire<double>
	// on the same corpus in the pinned Abseil charconv.cc.
	if zeros != 1140 || fast != 29711 || slow != 1917 {
		t.Fatalf("zero=%d fast=%d fallback=%d", zeros, fast, slow)
	}
	if got := fmt.Sprintf("%x", hash.Sum(nil)); got != digest {
		t.Fatalf("absl::SimpleAtod digest: %s, want %s", got, digest)
	}
}

func TestStructuredDecimalLimits(t *testing.T) {
	for _, invalid := range []string{"n=.1", "n=0.0001", "n=1000000000000.0", "n=1.2.3", "n=2.e3"} {
		if _, ok := ParseDictionary(invalid); ok {
			t.Fatalf("accepted %q", invalid)
		}
	}
	p := newStructuredHeaderParser("-000.000")
	if v, ok := p.readNumber().(float64); !ok || v != 0 || !math.Signbit(v) {
		t.Fatalf("negative zero %v,%t", v, ok)
	}
}

func TestSimpleAtodOutsideStructuredRange(t *testing.T) {
	for _, text := range []string{"0.0001", "0.0000000001", "1.0000", "1000000000000.000", "9999999999999999999"} {
		v := 1.0
		if simpleAtod(text, &v) || v != 0 {
			t.Errorf("out-of-range %q yielded %g", text, v)
		}
	}
}
