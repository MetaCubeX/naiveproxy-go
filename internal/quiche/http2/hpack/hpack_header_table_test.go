package hpack

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestOriginalTable(t *testing.T) {
	tab := NewHpackHeaderTable()
	var input, results bytes.Buffer
	fmt.Fprintln(&results, "61,99")
	operate := func(mode int, limit uint64, name, value string) {
		fmt.Fprintln(&input, mode, limit, name, value)
		switch mode {
		case 0:
			tab.SetSettingsHeaderTableSize(limit)
		case 1:
			tab.SetMaxSize(limit)
		case 2:
			tab.TryAddEntry(name, value)
		}
		fmt.Fprintf(&results, "%d,%d,%d,%d,%d", tab.SettingsSizeBound(), tab.MaxSize(), tab.Size(), tab.GetByName(name), tab.GetByNameAndValue(name, value))
		for it, end := tab.EvictionSet(name, value); it != end; it.incr() {
			fmt.Fprintf(&results, ",%d", it.entry().AddedIndex())
		}
		results.WriteByte('\n')
	}
	operate(0, 68, "a", "b")
	for _, v := range []string{"1", "1", "2", "2", "1"} {
		operate(2, 0, "a", v)
	}
	operate(1, 33, "a", "b")
	operate(2, 0, "a", "b")
	operate(0, 4096, "a", "b")
	rng := rand.New(rand.NewSource(154))
	for i := 0; i < 8192; i++ {
		names := []string{":method", "x-test", "padding", "padding-type-request", ":authority", "a", "x", "user-agent", "accept"}
		values := []string{"CONNECT", "GET", "POST", "x", "1", "2", "3", "4", strings.Repeat("X", 255)}
		name := names[rng.Intn(len(names))]
		value := values[rng.Intn(len(values))]
		var limit uint64
		mode := 2
		switch rng.Intn(24) {
		case 0:
			limit = uint64(rng.Intn(4097))
			mode = 0
		case 1:
			limit = uint64(rng.Intn(int(tab.SettingsSizeBound()) + 1))
			mode = 1
		case 2, 3, 4:
			mode = 3
		}
		operate(mode, limit, name, value)
	}
	if path := os.Getenv("QUICHE_TABLE_REFERENCE"); path != "" {
		cmd := exec.Command(path)
		cmd.Stdin = bytes.NewReader(input.Bytes())
		cmd.Stderr = os.Stderr
		want, e := cmd.Output()
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(want, results.Bytes()) {
			lines := strings.Split(string(want), "\n")
			for i, row := range strings.Split(results.String(), "\n") {
				if i >= len(lines) {
					t.Fatal("truncated output")
				}
				if row != lines[i] {
					t.Fatalf("step %d got %s want %s", i, row, lines[i])
				}
			}
			t.Fatal("extra output")
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256(results.Bytes()))
	t.Logf("%d steps %s", bytes.Count(input.Bytes(), []byte{'\n'}), digest)
	if digest != "4912098b3faaf1d8a536053b2ad32a5268f27f4ec782c362fbb16988b2d8154f" {
		t.Fatal("trace differed from QUICHE")
	}
}
func TestStatic(t *testing.T) {
	tab := ObtainHpackStaticTable()
	if len(tab.GetStaticEntries()) != 61 || len(tab.GetStaticIndex()) != 61 {
		t.Fatal("HPACK table bounds")
	}
	for i, f := range HpackStaticTableVector() {
		e := tab.GetStaticEntries()[i]
		if e.Name() != f.Name || e.Value() != f.Value || e.Size() != uint64(32+len(f.Name)+len(f.Value)) || e.GetDebugString() == "" {
			t.Fatal(i)
		}
		if v, ok := tab.GetStaticIndex()[HpackLookupEntry{f.Name, f.Value}]; !ok || v != uint64(i) {
			t.Fatal(i)
		}
	}
	for i, s := range HpackHuffmanCodeVector() {
		if int(s.ID) != i || s.Code<<(s.Length) != 0 {
			t.Fatal(i)
		}
	}
}

// Entry addresses are used directly by both HPACK indexes. Exercise each
// block boundary and reuse of the final block after draining the queue.
func TestDynamicEntryTableBlocks(t *testing.T) {
	var q chunkedQueue
	var entries []*HpackEntry
	for _, size := range []int{4, 8, 16, 32, 64, 64} {
		for i := 0; i < size; i++ {
			q.pushBack(NewHpackEntry("name", "value", uint64(len(entries))))
			entries = append(entries, q.back())
		}
		if len(q.tail.block.entries) != size || q.tail.ptr != size {
			t.Fatalf("size %d, tail at %d/%d", q.size, q.tail.ptr, len(q.tail.block.entries))
		}
	}
	it := q.begin()
	for i, entry := range entries {
		if it == q.end() || it.entry() != entry || it.entry().AddedIndex() != uint64(i) {
			t.Fatalf("entry %d moved", i)
		}
		it.incr()
	}
	if it != q.end() {
		t.Fatal("iterator did not reach the end")
	}
	last := q.tail.block
	for i, entry := range entries {
		if q.front() != entry {
			t.Fatalf("front %d moved", i)
		}
		q.popFront()
		if *entry != (HpackEntry{}) {
			t.Fatalf("retired entry %d retained strings", i)
		}
	}
	if !q.empty() || q.begin() != q.end() {
		t.Fatal("queue did not drain")
	}
	q.pushBack(NewHpackEntry("another", "entry", 200))
	if q.head.block != last || q.front() != &last.entries[0] || q.back() != q.front() {
		t.Fatal("empty queue did not reuse its last block")
	}
}
