package common

import "testing"

func TestLinkedHashMapInsertionOrder(t *testing.T) {
	var m QuicheLinkedHashMap[int, int]
	first, _ := m.Insert(6, 60)
	for i := 1; i <= 512; i++ {
		if i != 6 {
			m.Insert(i, 10*i)
		}
	}
	if x, inserted := m.Insert(6, 1); inserted || x != first || x.value != 60 || m.Begin() != first || m.Size() != 512 {
		t.Fatal("iterator invalidated or overwritten")
	}
	if m.Erase(0) || !m.Erase(512) || !m.Erase(1) || !m.Erase(6) || m.Contains(6) {
		t.Fatal("erase")
	}
	m.Insert(1, 1)
	for i := 2; i < 512; i++ {
		if i == 6 {
			continue
		}
		if e := m.Begin(); e.key != i || e.value != 10*i || !m.Erase(i) {
			t.Fatal(i)
		}
	}
	if m.Size() != 1 || m.Begin().value != 1 || !m.Erase(1) || !m.Empty() || m.last != nil {
		t.Fatal("reinsert or drain")
	}
}
