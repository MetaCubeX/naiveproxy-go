// Copyright (c) 2019 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_interval_set.h in NaiveProxy v154.0.8037.49-5.

package core

import (
	"fmt"
	"sort"
	"strings"
)

// QuicIntervalSet stores non-empty disjoint intervals ordered by minimum.
// Adjacent intervals are coalesced.
type intervalSet []interval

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

func (s intervalSet) toString() string {
	var out strings.Builder
	out.WriteByte('{')
	for _, i := range s {
		fmt.Fprintf(&out, " [%d, %d)", i.lo, i.hi)
	}
	out.WriteString(" }")
	return out.String()
}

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
	// intervals_.lower_bound compares starts. QuicIntervalSet::LowerBound
	// also considers an interval containing the point.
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
	s.replace(start, it, union)
}

// A sorted slice can erase [start, it) and insert its union in one move.
func (s *intervalSet) replace(start, it int, union interval) {
	a := *s
	if it == start {
		a = append(a, interval{})
		copy(a[start+1:], a[start:])
	} else if it > start+1 {
		a = a[:start+1+copy(a[start+1:], a[it:])]
	}
	a[start] = union
	*s = a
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

func (s intervalSet) upperBound(value uint64) int {
	return sort.Search(len(s), func(i int) bool { return s[i].lo > value })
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

// FindNextIntersectingPairImpl is used only by
// FindNextIntersectingPairAndEraseHoles. The first element of s is the
// current iterator, so on_hole can erase a prefix without moving the tail.
func (s *intervalSet) findNextIntersectingPairImpl(other intervalSet, theirs *int) bool {
	if len(*s) == 0 || *theirs == len(other) {
		return false
	}
	for !(*s)[0].intersects(other[*theirs]) {
		mine := 0
		for mine != len(*s) && (*s)[mine].hi <= other[*theirs].lo {
			mine++
		}
		*s = (*s)[mine:]
		if len(*s) == 0 {
			return false
		}
		for *theirs != len(other) && other[*theirs].hi <= (*s)[0].lo {
			*theirs++
		}
		if *theirs == len(other) {
			*s = nil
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
	mine := s.findIntersectionCandidate(other)
	*s = (*s)[mine:]
	theirs := other.findIntersectionCandidate(*s)

	// Inserts precede the unvisited suffix. Accumulate that prefix in
	// order so splitting an interval never overwrites the next one.
	var result intervalSet
	for s.findNextIntersectingPairImpl(other, &theirs) {
		i := (*s)[0]
		s.popFront()
		var intersection interval
		for theirs != len(other) && i.intersectsWithOutput(other[theirs], &intersection) {
			result = append(result, intersection)
			theirs++
		}
		theirs--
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
