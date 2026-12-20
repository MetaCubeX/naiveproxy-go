package qpack

import (
	"github.com/metacubex/naiveproxy-go/internal/quiche/http2/hpack"
	"testing"
)

func TestQpackStaticTable(t *testing.T) {
	tab := ObtainQpackStaticTable()
	if len(tab.GetStaticEntries()) != 99 || len(tab.GetStaticIndex()) != 99 {
		t.Fatal("QPACK table bounds")
	}
	for i, entry := range QpackStaticTableVector() {
		if id, ok := tab.GetStaticIndex()[hpack.HpackLookupEntry{Name: entry.Name, Value: entry.Value}]; !ok || id != uint64(i) {
			t.Fatal(i)
		}
	}
	if tab.GetStaticNameIndex()[":method"] != 15 {
		t.Fatal("must index first method")
	}
}
