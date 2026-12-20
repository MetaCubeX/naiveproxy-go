package keccak

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"testing"
)

func TestSqueezeX2Reference(t *testing.T) {
	// Generated with BORINGSSL_keccak_squeeze_x2 at
	// ac39ea6853833c1f18fd23614091d11855e71752. Include the state metadata
	// after each input and output so a later call cannot hide an offset error.
	var trace bytes.Buffer
	dump := func(s *State) {
		trace.Write([]byte{byte(s.config), byte(s.phase), byte(s.requiredOutLen),
			byte(s.rateBytes), byte(s.absorbOffset), byte(s.squeezeOffset)})
	}
	var ctx [2]State
	for _, config := range []Config{SHA3_256, SHA3_512, SHAKE128, SHAKE256} {
		ctx[0].Init(config)
		rate, fixed := ctx[0].rateBytes, ctx[0].requiredOutLen
		for _, n := range []int{0, 1, rate - 1, rate, rate + 1, 2*rate - 1, 2 * rate, 2*rate + 1, 3*rate + 17, 2048} {
			for k := range ctx {
				ctx[k].Init(config)
				in := make([]byte, n)
				for i := range in {
					in[i] = byte(19*i + 5 + 7*k)
				}
				for len(in) > 0 {
					part := 29 + 41*k
					if part > len(in) {
						part = len(in)
					}
					ctx[k].Absorb(in[:part])
					in = in[part:]
				}
				ctx[k].Absorb(nil)
				dump(&ctx[k])
			}
			single := ctx
			sizes := []int{0, 1, rate - 1, rate, rate + 1, 2*rate + 17}
			if fixed != 0 {
				sizes = []int{fixed}
			}
			for _, m := range sizes {
				outs := [2][]byte{make([]byte, m), make([]byte, m)}
				SqueezeX2(&ctx, outs)
				for k := range ctx {
					trace.Write(outs[k])
					dump(&ctx[k])
					want := make([]byte, m)
					single[k].Squeeze(want)
					if !bytes.Equal(outs[k], want) || ctx[k] != single[k] {
						t.Fatalf("config %d, in %d, out %d, lane %d differs from scalar", config, n, m, k)
					}
				}
			}
		}
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(trace.Bytes())); got != "484866d0d386785d8a85c9a63597126d7da72b6dc0b0798ca522800839d4749e" {
		t.Fatalf("reference digest %s", got)
	}
}

func TestSqueezeX2Checks(t *testing.T) {
	var pair [2]State
	initPair := func(config Config) {
		for i := range pair {
			pair[i].Init(config)
		}
	}
	check := func(name string, n, m int) {
		t.Helper()
		before := pair
		defer func() {
			if recover() == nil {
				t.Errorf("%s accepted", name)
			}
			if before != pair {
				t.Errorf("%s changed state", name)
			}
		}()
		SqueezeX2(&pair, [2][]byte{make([]byte, n), make([]byte, m)})
	}
	initPair(SHAKE128)
	check("different output sizes", 0, 1)
	pair[1].Absorb([]byte{1})
	check("different absorbed counts", 1, 1)
	initPair(SHAKE128)
	pair[1].Squeeze(nil)
	check("different phases", 1, 1)
	pair[0].Squeeze([]byte{0})
	check("different output offsets", 1, 1)
	initPair(SHAKE128)
	pair[1].Init(SHAKE256)
	check("different configurations", 1, 1)
	initPair(SHA3_256)
	check("short fixed output", 31, 31)
	SqueezeX2(&pair, [2][]byte{make([]byte, 32), make([]byte, 32)})
	check("repeated fixed output", 32, 32)
}

func TestShortX2(t *testing.T) {
	for _, config := range []Config{SHA3_256, SHA3_512, SHAKE128, SHAKE256} {
		var state State
		state.Init(config)
		size := state.requiredOutLen
		if size == 0 {
			size = 2*state.rateBytes + 1
		}
		for _, n := range []int{0, 1, 33, state.rateBytes - 1} {
			ins := [2][]byte{bytes.Repeat([]byte{0x55}, n), bytes.Repeat([]byte{0xaa}, n)}
			outs := [2][]byte{make([]byte, size), make([]byte, size)}
			ShortX2(outs, ins, config)
			for k := range outs {
				want := make([]byte, size)
				Keccak(want, ins[k], config)
				if !bytes.Equal(outs[k], want) {
					t.Fatalf("config %d, length %d, lane %d", config, n, k)
				}
			}
		}
	}
}

func TestShortX2Checks(t *testing.T) {
	check := func(name string, config Config, n, m, size int) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s accepted", name)
			}
		}()
		ShortX2([2][]byte{make([]byte, size), make([]byte, size)}, [2][]byte{make([]byte, n), make([]byte, m)}, config)
	}
	check("different input sizes", SHAKE256, 32, 33, 128)
	check("full block", SHAKE256, 136, 136, 128)
	check("overlong input", SHAKE128, 169, 169, 1)
	check("short fixed output", SHA3_256, 33, 33, 31)
	check("TurboSHAKE", TurboSHAKE128, 33, 33, 1)
}
