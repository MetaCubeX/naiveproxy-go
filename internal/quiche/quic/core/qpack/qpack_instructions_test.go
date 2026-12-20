// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/qpack/qpack_instructions.cc in NaiveProxy v154.0.8037.49-5.

package qpack

import "testing"

// Check the invariants from ValidateLangague, including the 0xff opcode.
func TestQpackLanguages(t *testing.T) {
	for name, language := range map[string]Language{
		"encoder": encoderStreamLanguage, "decoder": decoderStreamLanguage,
		"prefix": prefixLanguage, "request": requestStreamLanguage,
	} {
		for _, instruction := range language {
			if instruction.opcode.Value&^instruction.opcode.Mask != 0 {
				t.Fatalf("%s: invalid opcode %#v", name, instruction.opcode)
			}
		}
		decoder := InstructionDecoder{language: language}
		for b := 0; b <= 0xff; b++ {
			matchCount := 0
			for _, instruction := range language {
				if byte(b)&instruction.opcode.Mask == instruction.opcode.Value {
					matchCount++
					if decoder.lookupOpcode(byte(b)) != instruction {
						t.Fatalf("%s: opcode %#x selected another instruction", name, b)
					}
				}
			}
			if matchCount != 1 {
				t.Fatalf("%s: opcode %#x matched %d instructions", name, b, matchCount)
			}
		}
	}
}

func TestQpackOptionValues(t *testing.T) {
	if HuffmanEnabled != 0 || HuffmanDisabled != 1 || CookieCrumblingEnabled != 0 || CookieCrumblingDisabled != 1 {
		t.Fatal("option numbers differ from the QUICHE enum declarations")
	}
}
