// Copyright (C) 1995-2026 Jean-loup Gailly, Mark Adler
// Modified for Go, see licenses/zlib.txt.
// Go translation of third_party/zlib/inftrees.{h,c} in NaiveProxy v154.0.8037.49-5.

package zlib

type code struct {
	op, bits uint8
	val      uint16
}

const (
	enoughLens  = 1332
	enoughDists = 592
	enough      = enoughLens + enoughDists
)

type codeType int

const (
	codes codeType = iota
	lens
	dists
)

const maxBits = 15

var lbase = [...]uint16{
	3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
	35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258, 0, 0,
}

var lext = [...]uint16{
	16, 16, 16, 16, 16, 16, 16, 16, 17, 17, 17, 17, 18, 18, 18, 18,
	19, 19, 19, 19, 20, 20, 20, 20, 21, 21, 21, 21, 16, 68, 193,
}

var dbase = [...]uint16{
	1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
	257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577, 0, 0,
}

var dext = [...]uint16{
	16, 16, 16, 16, 17, 17, 18, 18, 19, 19, 20, 20, 21, 21, 22, 22,
	23, 23, 24, 24, 25, 25, 26, 26, 27, 27, 28, 28, 29, 29, 64, 64,
}

// inflateTable advances *table past the new entries. Return -1 for
// invalid lengths, 1 for insufficient space, or 0 on success.
func inflateTable(typ codeType, lengths []uint16, table *[]code, bits *int, work []uint16) int {
	var count, offs [maxBits + 1]uint16
	for _, k := range lengths {
		count[k]++
	}
	root := *bits
	max := maxBits
	for max >= 1 && count[max] == 0 {
		max--
	}
	if root > max {
		root = max
	}
	if max == 0 {
		(*table)[0] = code{64, 1, 0}
		(*table)[1] = (*table)[0]
		*table = (*table)[2:]
		*bits = 1
		return 0
	}
	min := 1
	for min < max && count[min] == 0 {
		min++
	}
	if root < min {
		root = min
	}
	left := 1
	for n := 1; n <= maxBits; n++ {
		left <<= 1
		left -= int(count[n])
		if left < 0 {
			return -1
		}
	}
	if left > 0 && (typ == codes || max != 1) {
		return -1
	}
	for n := 1; n < maxBits; n++ {
		offs[n+1] = offs[n] + count[n]
	}
	for sym, n := range lengths {
		if n != 0 {
			work[offs[n]] = uint16(sym)
			offs[n]++
		}
	}
	var base []uint16
	var extra []uint16
	match := 0
	switch typ {
	case codes:
		match = 20
	case lens:
		base = lbase[:]
		extra = lext[:]
		match = 257
	case dists:
		base = dbase[:]
		extra = dext[:]
	}
	huff, sym, n := 0, 0, min
	next, curr, drop, low := 0, root, 0, -1
	used := 1 << root
	mask := used - 1
	if typ == lens && used > enoughLens || typ == dists && used > enoughDists {
		return 1
	}
	for {
		here := code{bits: uint8(n - drop)}
		v := int(work[sym])
		if v+1 < match {
			here.val = work[sym]
		} else if v >= match {
			here.op = uint8(extra[v-match])
			here.val = base[v-match]
		} else {
			here.op = 32 + 64
		}
		incr := 1 << (n - drop)
		fill := 1 << curr
		min = fill
		for fill != 0 {
			fill -= incr
			(*table)[next+(huff>>drop)+fill] = here
		}
		incr = 1 << (n - 1)
		for huff&incr != 0 {
			incr >>= 1
		}
		if incr != 0 {
			huff &= incr - 1
			huff += incr
		} else {
			huff = 0
		}
		sym++
		count[n]--
		if count[n] == 0 {
			if n == max {
				break
			}
			n = int(lengths[work[sym]])
		}
		if n > root && huff&mask != low {
			if drop == 0 {
				drop = root
			}
			next += min
			curr = n - drop
			left = 1 << curr
			for curr+drop < max {
				left -= int(count[curr+drop])
				if left <= 0 {
					break
				}
				curr++
				left <<= 1
			}
			used += 1 << curr
			if typ == lens && used > enoughLens || typ == dists && used > enoughDists {
				return 1
			}
			low = huff & mask
			(*table)[low] = code{uint8(curr), uint8(root), uint16(next)}
		}
	}
	if huff != 0 {
		(*table)[next+huff] = code{64, uint8(n - drop), 0}
	}
	*table = (*table)[used:]
	*bits = root
	return 0
}
