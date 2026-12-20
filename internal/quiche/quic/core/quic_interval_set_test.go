package core

import (
	"math/rand"
	"testing"
)

func TestIntervalEmptyAndAdjacent(t *testing.T) {
	span := interval{10, 20}
	for _, empty := range []interval{{0, 0}, {15, 15}, {21, 3}} {
		if !empty.empty() || empty.length() != 0 || span.containsInterval(empty) || span.intersects(empty) || !span.separated(empty) {
			t.Fatal("empty interval", empty)
		}
		if span.spanningUnion(empty) {
			t.Fatal("empty interval widened the union", empty)
		}
	}
	adjacent := interval{20, 23}
	if span.intersects(adjacent) || span.separated(adjacent) || !span.spanningUnion(adjacent) || span != (interval{10, 23}) {
		t.Fatal("adjacent intervals", span)
	}
	var s intervalSet
	s.add(2, 4)
	s.add(8, 11)
	s.add(15, 17)
	s.add(4, 15)
	if len(s) != 1 || s[0] != (interval{2, 17}) || !s.isDisjoint(interval{17, 20}) || s.containsRange(5, 5) {
		t.Fatal("spanning union", s)
	}
	s.difference(5, 11)
	if len(s) != 2 || !s.trimLessThan(15) || len(s) != 1 || s[0] != (interval{15, 17}) || s.trimLessThan(15) {
		t.Fatal("trim", s)
	}
}

func TestIntervalIntersection(t *testing.T) {
	rng := rand.New(rand.NewSource(111))
	for i := 0; i < 1024; i++ {
		var lists [2]intervalSet
		var bits [2][96]bool
		for k := range lists {
			n := rng.Intn(34)
			for j := 0; j < n; j++ {
				start := rng.Intn(80)
				stop := start + rng.Intn(17)
				lists[k].add(uint64(start), uint64(stop))
				for x := start; x < stop; x++ {
					bits[k][x] = true
				}
			}
		}
		got := append(intervalSet(nil), lists[0]...)
		got.intersection(lists[1])
		for x := range bits[0] {
			if got.contains(uint64(x)) != (bits[0][x] && bits[1][x]) {
				t.Fatal(i, x, lists, got)
			}
		}
		for x, part := range got {
			if part.empty() || x > 0 && part.lo <= got[x-1].hi {
				t.Fatal("intersection not normalized", got)
			}
		}
	}
}

func TestInvalidPacketNumberSpace(t *testing.T) {
	if getPacketNumberSpace(levelCount) != spaceCount || getEncryptionLevelToSendAckOfSpace(spaceCount) != levelCount || levelCount.String() != "Unknown(4)" {
		t.Fatal("invalid encryption level or number space was accepted")
	}
	if name := quicErrorCodeToString(quicErrorCode(0xffffffff)); name != "INVALID_ERROR_CODE" {
		t.Fatal(name)
	}
}
