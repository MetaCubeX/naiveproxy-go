package core

import "testing"

func TestLinkedHashMapInsertionOrder(t *testing.T) {
	var m quicheLinkedHashMap[int, int]
	first, _ := m.insert(6, 60)
	for i := 1; i <= 512; i++ {
		if i != 6 {
			m.insert(i, 10*i)
		}
	}
	if x, inserted := m.insert(6, 1); inserted || x != first || x.value != 60 || m.begin() != first || m.size() != 512 {
		t.Fatal("iterator invalidated or overwritten")
	}
	if m.erase(0) || !m.erase(512) || !m.erase(1) || !m.erase(6) || m.contains(6) {
		t.Fatal("erase")
	}
	m.insert(1, 1)
	for i := 2; i < 512; i++ {
		if i == 6 {
			continue
		}
		if e := m.begin(); e.key != i || e.value != 10*i || !m.erase(i) {
			t.Fatal(i)
		}
	}
	if m.size() != 1 || m.begin().value != 1 || !m.erase(1) || !m.empty() || m.last != nil {
		t.Fatal("reinsert or drain")
	}
}
