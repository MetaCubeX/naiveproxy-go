// Copyright 2025 The Abseil Authors. See licenses/abseil.txt.
// Go translation of absl/container/chunked_queue.h in NaiveProxy v154.0.8037.49-5.

package hpack

// DynamicEntryTable is absl::chunked_queue<HpackEntry, 4, 64>. Existing
// entries must keep their addresses while the two indexes point to them.
const (
	blockSizeMin = 4
	blockSizeMax = 64
)

type chunkedQueueBlock struct {
	next    *chunkedQueueBlock
	entries []HpackEntry
}

type entryIterator struct {
	block *chunkedQueueBlock
	ptr   int
}

func (it entryIterator) entry() *HpackEntry { return &it.block.entries[it.ptr] }

func (it *entryIterator) incr() {
	it.ptr++
	if it.ptr == len(it.block.entries) && it.block.next != nil {
		*it = entryIterator{block: it.block.next}
	}
}

type chunkedQueue struct {
	head, tail entryIterator
	size       int
}

func (q *chunkedQueue) empty() bool { return q.size == 0 }

func (q *chunkedQueue) pushBack(entry HpackEntry) {
	*q.allocateBack() = entry
	q.size++
	q.tail.ptr++
}

func (q *chunkedQueue) front() *HpackEntry { return q.head.entry() }
func (q *chunkedQueue) back() *HpackEntry  { return &q.tail.block.entries[q.tail.ptr-1] }

func (q *chunkedQueue) begin() entryIterator { return q.head }
func (q *chunkedQueue) end() entryIterator   { return q.tail }

func (q *chunkedQueue) newBlockSize() int {
	if q.tail.block == nil {
		return blockSizeMin
	}
	n := 2 * len(q.tail.block.entries)
	if n > blockSizeMax {
		n = blockSizeMax
	}
	return n
}

func (q *chunkedQueue) addTailBlock() {
	b := &chunkedQueueBlock{entries: make([]HpackEntry, q.newBlockSize())}
	if q.head.block == nil {
		q.head = entryIterator{block: b}
	} else {
		q.tail.block.next = b
	}
	q.tail = entryIterator{block: b}
}

func (q *chunkedQueue) allocateBack() *HpackEntry {
	if q.tail.block == nil || q.tail.ptr == len(q.tail.block.entries) {
		q.addTailBlock()
	}
	return q.tail.entry()
}

func (q *chunkedQueue) popFront() {
	if q.empty() {
		panic("HPACK: pop of empty entry queue")
	}
	*q.head.entry() = HpackEntry{}
	q.head.ptr++
	q.size--
	if q.empty() {
		q.head.ptr, q.tail.ptr = 0, 0
		return
	}
	if q.head.ptr == len(q.head.block.entries) {
		q.head = entryIterator{block: q.head.block.next}
	}
}
