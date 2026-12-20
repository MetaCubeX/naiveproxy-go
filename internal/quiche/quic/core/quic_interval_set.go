// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_interval.h and quic_interval_set.h in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"sort"
	"strings"
)

// Offsets, stream IDs and packet numbers all use half-open intervals.
type interval struct{ lo, hi uint64 }

func (i interval) empty() bool { return i.lo >= i.hi }

func (i interval) length() uint64 {
	if i.empty() {
		return 0
	}
	return i.hi - i.lo
}

func (i interval) contains(value uint64) bool {
	return i.lo <= value && i.hi > value
}

func (i interval) containsInterval(other interval) bool {
	return !i.empty() && !other.empty() && i.lo <= other.lo && i.hi >= other.hi
}

func (i interval) intersects(other interval) bool {
	return !i.empty() && !other.empty() && i.lo < other.hi && i.hi > other.lo
}

func (i interval) intersectsWithOutput(other interval, out *interval) bool {
	if !i.intersects(other) {
		return false
	}
	if out != nil {
		*out = interval{maxBytes(i.lo, other.lo), minBytes(i.hi, other.hi)}
	}
	return true
}

func (i interval) separated(other interval) bool {
	if i.empty() || other.empty() {
		return true
	}
	return other.hi < i.lo || i.hi < other.lo
}

func (i *interval) spanningUnion(other interval) bool {
	if other.empty() {
		return false
	}
	if i.empty() {
		*i = other
		return true
	}
	modified := false
	if other.lo < i.lo {
		i.lo = other.lo
		modified = true
	}
	if other.hi > i.hi {
		i.hi = other.hi
		modified = true
	}
	return modified
}

// QuicIntervalSet stores non-empty disjoint intervals ordered by minimum.
// Adjacent intervals are coalesced.
type intervalSet []interval

func (s intervalSet) spanningInterval() interval {
	var result interval
	if len(s) != 0 {
		result.lo = s[0].lo
		result.hi = s[len(s)-1].hi
	}
	return result
}

func (s *intervalSet) add(lo, hi uint64) {
	item := interval{lo, hi}
	if item.empty() {
		return
	}
	a := *s
	it := sort.Search(len(a), func(i int) bool { return a[i].lo >= item.lo })
	union := item
	if it > 0 {
		it--
		if a[it].separated(union) {
			it++
		}
	}
	start := it
	for it < len(a) && !a[it].separated(union) {
		union.spanningUnion(a[it])
		it++
	}
	// Replace the entire range with its union in one move.
	if it == start {
		a = append(a, interval{})
		copy(a[start+1:], a[start:])
	} else if it > start+1 {
		a = a[:start+1+copy(a[start+1:], a[it:])]
	}
	a[start] = union
	*s = a
}

func (s *intervalSet) addOptimizedForAppend(lo, hi uint64) {
	if len(*s) == 0 {
		s.add(lo, hi)
		return
	}
	last := &(*s)[len(*s)-1]
	if lo < last.lo || lo > last.hi {
		s.add(lo, hi)
		return
	}
	if hi <= last.hi {
		return
	}
	last.hi = hi
}

func (s *intervalSet) popFront() { *s = (*s)[1:] }

func (s *intervalSet) trimLessThan(value uint64) bool {
	trimmed := 0
	for len(*s) != 0 {
		first := &(*s)[0]
		if first.lo >= value {
			break
		}
		trimmed++
		if first.hi <= value {
			s.popFront()
			continue
		}
		first.lo = value
		break
	}
	return trimmed != 0
}

func (s intervalSet) upperBound(value uint64) int {
	return sort.Search(len(s), func(i int) bool { return s[i].lo > value })
}

func (s intervalSet) contains(value uint64) bool {
	it := s.upperBound(value)
	if it == 0 {
		return false
	}
	it--
	return s[it].contains(value)
}

func (s intervalSet) containsRange(lo, hi uint64) bool {
	it := s.upperBound(lo)
	if it == 0 {
		return false
	}
	it--
	return s[it].containsInterval(interval{lo, hi})
}

func (s intervalSet) isDisjoint(probe interval) bool {
	if probe.empty() {
		return true
	}
	it := s.upperBound(probe.lo)
	if it != len(s) && probe.hi > s[it].lo {
		return false
	}
	if it == 0 {
		return true
	}
	it--
	return s[it].hi <= probe.lo
}

func (s intervalSet) findIntersectionCandidate(other intervalSet) int {
	mine := s.upperBound(other[0].lo)
	if mine != 0 {
		mine--
	}
	return mine
}

// FindNextIntersectingPairImpl with its non-mutating on_hole callback.
// Intersection builds the surviving intervals in a separate slice.
func (s intervalSet) findNextIntersectingPairImpl(other intervalSet, mine, theirs *int) bool {
	if *mine == len(s) || *theirs == len(other) {
		return false
	}
	for !s[*mine].intersects(other[*theirs]) {
		for *mine != len(s) && s[*mine].hi <= other[*theirs].lo {
			*mine++
		}
		if *mine == len(s) {
			return false
		}
		for *theirs != len(other) && other[*theirs].hi <= s[*mine].lo {
			*theirs++
		}
		if *theirs == len(other) {
			return false
		}
	}
	return true
}

func (s *intervalSet) intersection(other intervalSet) {
	if !s.spanningInterval().intersects(other.spanningInterval()) {
		*s = nil
		return
	}
	// Keep unvisited input separate from the result slice. Skipped holes
	// are discarded without invalidating the two source indices.
	items := (*s)[s.findIntersectionCandidate(other):]
	mine, theirs := 0, other.findIntersectionCandidate(items)
	var result intervalSet
	for items.findNextIntersectingPairImpl(other, &mine, &theirs) {
		i := items[mine]
		var part interval
		for theirs != len(other) && i.intersectsWithOutput(other[theirs], &part) {
			result = append(result, part)
			theirs++
		}
		theirs--
		mine++
	}
	*s = result
}

func (s *intervalSet) difference(lo, hi uint64) {
	probe := interval{lo, hi}
	if !s.spanningInterval().intersects(probe) {
		return
	}
	s.differenceSet(intervalSet{probe})
}

func (s *intervalSet) differenceSet(other intervalSet) {
	if len(*s) == 0 {
		return
	}
	var result intervalSet
	mine := 0
	myInterval := (*s)[mine]
	theirs := 0
	for mine < len(*s) {
		if theirs == len(other) || myInterval.hi <= other[theirs].lo {
			result = append(result, myInterval)
			myInterval = interval{}
		} else if other[theirs].hi <= myInterval.lo {
			theirs++
		} else if myInterval.lo < other[theirs].lo {
			result = append(result, interval{myInterval.lo, other[theirs].lo})
			myInterval.lo = other[theirs].hi
		} else {
			myInterval.lo = other[theirs].hi
		}
		if myInterval.empty() {
			mine++
			if mine < len(*s) {
				myInterval = (*s)[mine]
			}
		}
	}
	*s = result
}

func (s *intervalSet) complement(lo, hi uint64) {
	var span intervalSet
	span.add(lo, hi)
	span.differenceSet(*s)
	*s = span
}

func (s intervalSet) toString() string {
	var out strings.Builder
	out.WriteByte('{')
	for _, i := range s {
		fmt.Fprintf(&out, " [%d, %d)", i.lo, i.hi)
	}
	out.WriteString(" }")
	return out.String()
}
