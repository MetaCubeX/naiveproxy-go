// Copyright (c) 2024 The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/quiche_intrusive_list.h in NaiveProxy v154.0.8037.49-5.

package qpack

// QuicheIntrusiveLink and QuicheIntrusiveList specialized for
// NewQpackBlockingManager::StreamRecord. A linked record and its list
// must stay at stable addresses, including the end sentinel.
type blockedStreamLink struct {
	next, prev *streamRecord
}

type blockedStreamList struct {
	sentinel streamRecord
}

func (l *blockedStreamList) pushBack(obj *streamRecord) {
	l.insertLink(&l.sentinel, obj)
}

func (*blockedStreamList) insertLink(nextLink, obj *streamRecord) *streamRecord {
	objLink := &obj.blockedStreamLink
	objLink.next = nextLink
	initialNextPrev := nextLink.prev
	objLink.prev = initialNextPrev
	initialNextPrev.next = obj
	nextLink.prev = obj
	return obj
}

func (*blockedStreamList) erase(obj *streamRecord) *streamRecord {
	objLink := &obj.blockedStreamLink
	objLink.next.prev = objLink.prev
	objLink.prev.next = objLink.next
	nextLink := objLink.next
	objLink.next = nil
	objLink.prev = nil
	return nextLink
}

func (*blockedStreamList) isLinked(obj *streamRecord) bool {
	return obj.next != nil
}

func (l *blockedStreamList) clear() {
	l.sentinel.next = &l.sentinel
	l.sentinel.prev = &l.sentinel
}
