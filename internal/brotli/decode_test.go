package brotli

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"os/exec"
	"testing"
)

var le = binary.LittleEndian

func addU32(b []byte, values ...int) []byte {
	for _, v := range values {
		b = le.AppendUint32(b, uint32(v))
	}
	return b
}
func reference(t *testing.T, ref string, input []byte) []byte {
	t.Helper()
	cmd := exec.Command(ref)
	cmd.Stdin = bytes.NewReader(input)
	cmd.Stderr = os.Stderr
	b, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
func pattern(size, mask int) []byte {
	data := make([]byte, size)
	state := uint32(1)
	for i := range data {
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		data[i] = byte(int(state) & mask)
	}
	return data
}

type vector struct {
	data         []byte
	q, win, mode int
}

func samples(t *testing.T) []vector {
	t.Helper()
	certs, err := os.ReadFile("../net/cert/chrome_root_store.bin")
	if err != nil {
		t.Fatal(err)
	}
	p := []byte("<!DOCTYPE html><html><head><script src='/app.js'></script><link rel='stylesheet' href='/assets/index.css'></head><body>Compression with a built-in dictionary. http://www.example.com/January Tuesday Manchester TESTING</body></html>")
	items := []vector{
		{nil, 4, 22, 0}, {[]byte("x"), 0, 12, 0}, {pattern(1023, 255), 1, 12, 0},
		{bytes.Repeat(p, 2300), 6, 10, 1}, {pattern(4096, 15), 4, 14, 0},
		{p, 11, 20, 1}, {certs[:4800], 7, 22, 0}, {bytes.Repeat([]byte{0}, 100000), 11, 10, 0},
		{append(append(pattern(3000, 255), bytes.Repeat(p, 70)...), pattern(579, 7)...), 5, 12, 2},
		{append(pattern(3432, 3), bytes.Repeat(p, 35)...), 2, 17, 1},
	}
	return items
}
func encode(t *testing.T, ref string, items []vector) []byte {
	var b []byte
	for _, s := range items {
		b = addU32(append(b, 'C'), len(s.data))
		b = append(b, s.data...)
		b = addU32(b, s.q, s.win, s.mode)
	}
	return reference(t, ref, b)
}

type trial struct {
	data         []byte
	chunk, space int
}

func trace(t *testing.T, idx int, x trial, hash io.Writer, ref *[]byte) int {
	t.Helper()
	s := CreateInstance()
	out := make([]byte, x.space)
	pos := 0
	var record []byte
	for step := 0; ; step++ {
		end := pos + x.chunk
		if end > len(x.data) {
			end = len(x.data)
		}
		n, w, r := s.DecompressStream(x.data[pos:end], out)
		if n < 0 || n > end-pos || w < 0 || w > len(out) {
			t.Fatalf("%d, %d: out of range %d %d", idx, step, n, w)
		}
		record = addU32(record[:0], int(r), int(s.GetErrorCode()), n, int(s.partialPosOut), w)
		record = append(record, out[:w]...)
		if ref != nil {
			b := *ref
			if !bytes.HasPrefix(b, record) {
				t.Fatalf("sample=%d len=%d chunk=%d cap=%d step=%d pos=%d state=%d code=%d result=%d used=%d total=%d written=%d, C code=%d result=%d used=%d total=%d written=%d", idx, len(x.data), x.chunk, x.space, step, pos, s.state, s.GetErrorCode(), r, n, s.partialPosOut, w, int32(le.Uint32(b[4:])), le.Uint32(b), le.Uint32(b[8:]), le.Uint32(b[12:]), le.Uint32(b[16:]))
			}
			*ref = b[len(record):]
		}
		hash.Write(record)
		pos += n
		if r <= ResultSuccess || r == ResultNeedsMoreInput && pos == len(x.data) {
			if r == ResultError {
				if n, w, r := s.DecompressStream(nil, out); r != ResultError || n != 0 || w != 0 {
					t.Fatal("non-sticky error")
				}
			}
			return step + 1
		}
		if n == 0 && w == 0 || s.partialPosOut > 16<<20 {
			t.Fatalf("no progress %d, %d", idx, step)
		}
	}
}
func compare(t *testing.T, ref string, trials []trial) string {
	t.Helper()
	var want *[]byte
	if ref != "" {
		var b []byte
		for _, x := range trials {
			b = addU32(append(b, 'D'), len(x.data))
			b = append(b, x.data...)
			b = addU32(b, x.chunk, x.space)
		}
		records := reference(t, ref, b)
		want = &records
	}
	hash := sha256.New()
	steps := 0
	for i, x := range trials {
		steps += trace(t, i, x, hash, want)
	}
	if want != nil && len(*want) != 0 {
		t.Fatal("extra records")
	}
	t.Logf("%d streams, %d steps", len(trials), steps)
	return fmt.Sprintf("%x", hash.Sum(nil))
}
func TestStreams(t *testing.T) {
	ref := os.Getenv("BROTLI_REFERENCE")
	items := samples(t)
	const name = "testdata/streams.bin"
	if ref != "" && os.Getenv("BROTLI_WRITE_SAMPLES") == "1" {
		if err := os.WriteFile(name, encode(t, ref, items), 0644); err != nil {
			t.Fatal(err)
		}
	}
	encoded, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if ref != "" && !bytes.Equal(encode(t, ref, items), encoded) {
		t.Fatal("C re-encoding mismatch")
	}
	var trials []trial
	for i, s := range items {
		size := int(le.Uint32(encoded))
		data := encoded[4 : 4+size : 4+size]
		encoded = encoded[4+size:]
		out := make([]byte, len(s.data))
		if n, r := Decompress(data, out); r != ResultSuccess || n != len(s.data) || !bytes.Equal(out, s.data) {
			t.Fatalf("sample %d: n=%d status=%d, want %d", i, n, r, len(s.data))
		}
		if len(out) > 0 {
			if _, r := Decompress(data, out[:len(out)-1]); r != ResultError {
				t.Fatal("short output")
			}
		}
		for _, pair := range [][2]int{{1, 41}, {2, 79}, {5, 17}, {27, 8192}, {28, 127}, {127, 1024}, {65536, 65536}} {
			trials = append(trials, trial{data, pair[0], pair[1]}, trial{append(data, 0xff, 0, 0xff), pair[0], pair[1]})
		}
		for j := 0; j < len(data); j += len(data)/30 + 1 {
			a := bytes.Clone(data)
			a[j] ^= byte(1 << (j % 8))
			trials = append(trials, trial{data[:j], 31, 211}, trial{a, 99999, 3221}, trial{a, 3, 911})
		}
	}
	for i := 0; i <= 255; i++ {
		trials = append(trials, trial{append([]byte{byte(i)}, pattern(i%25, 255)...), i%6 + 1, 211})
	}
	// A non-final metadata block of length three followed by ISLASTEMPTY.
	trials = append(trials, trial{[]byte{0x2c, 0x01, 'a', 'b', 'c', 3}, 1, 31})
	if sum := compare(t, ref, trials); sum != "4ef372f01743f89666b5a65ebf260a0d7995755e870670c828029668cb70434f" {
		t.Fatal(sum)
	}
}

func TestBitReaderRestoreAndUnload(t *testing.T) {
	// The first byte has three consumed bits. The 48-bit fill also reads
	// ahead, so unloading after a rollback must rewind within the same input.
	input := pattern(fastInputSlack+5, 255)
	const start = 3
	var br bitReader
	br.setInput(input, start)
	if !br.warmup() {
		t.Fatal("warmup")
	}
	br.dropBits(3)
	br.fillBitWindow(16)
	saved := br.saveState()
	br.takeBits(24)
	br.fillBitWindow16()
	br.restoreState(saved)
	if br.nextIn != start+7 || br.guardIn != br.nextIn || br.getAvailableBits() != 53 {
		t.Fatalf("rollback next=%d guard=%d bits=%d", br.nextIn, br.guardIn, br.getAvailableBits())
	}
	br.unload()
	if br.nextIn != start+1 || br.getAvailableBits() != 5 || br.val != uint64(input[start]>>3) {
		t.Fatalf("unload next=%d bits=%d value=%x", br.nextIn, br.getAvailableBits(), br.val)
	}
	if !br.pullByte() || br.takeBits(13) != int(input[start]>>3)|int(input[start+1])<<5 {
		t.Fatal("failed to reread prefetched byte")
	}
}

func TestHuffmanTreeGroupResume(t *testing.T) {
	// Two simple one-symbol trees. Split the input between the
	// second tree's four-bit header and its eight-bit symbol.
	d := CreateInstance()
	group := &d.literalHgroup
	group.init(256, 256, 2)
	d.br.setInput([]byte{0x11, 0x14}, 0)
	if r := d.huffmanTreeGroupDecode(group); r != needInput {
		t.Fatalf("partial group returned %d", r)
	}
	if d.header.htreeIndex != 1 || d.header.next != len(group.htrees[0]) || group.htrees[1] != nil {
		t.Fatalf("tree=%d offset=%d", d.header.htreeIndex, d.header.next)
	}
	d.br.setInput([]byte{'B'}, 0)
	if r := d.huffmanTreeGroupDecode(group); r != success {
		t.Fatalf("resumed group returned %d", r)
	}
	offset := 0
	for i, tree := range group.htrees {
		if len(tree) != 256 || &tree[0] != &group.codes[offset] || tree[0].value != uint16('A'+i) {
			t.Fatalf("tree %d at offset %d has %d entries", i, offset, len(tree))
		}
		offset += len(tree)
	}
}

func TestExtendedReference(t *testing.T) {
	ref := os.Getenv("BROTLI_REFERENCE")
	if ref == "" {
		t.Skip("BROTLI_REFERENCE not set")
	}
	certs, err := os.ReadFile("../net/cert/chrome_root_store.bin")
	if err != nil {
		t.Fatal(err)
	}
	var items []vector
	for q := 0; q <= 11; q++ {
		items = append(items, vector{certs, q, 10 + q, q % 3})
		for _, mask := range []int{0, 3, 7, 15, 63, 127, 255} {
			src := append(bytes.Clone(dictionaryData[:9471]), pattern(15000+q*51, mask)...)
			items = append(items, vector{src, q, 24 - q, (q + 1) % 3})
		}
	}
	encoded := encode(t, ref, items)
	for len(encoded) > 0 {
		var trials []trial
		for i := 0; i < 8 && len(encoded) > 0; i++ {
			n := int(le.Uint32(encoded))
			src := encoded[4 : 4+n : 4+n]
			encoded = encoded[4+n:]
			plain := make([]byte, len(items[0].data))
			if n, r := Decompress(src, plain); r != ResultSuccess || n != len(plain) || !bytes.Equal(plain, items[0].data) {
				t.Fatalf("q=%d win=%d: n=%d result=%d", items[0].q, items[0].win, n, r)
			}
			items = items[1:]
			trials = append(trials, trial{src, 13, 1031}, trial{src, 193, 259}, trial{src, 65536, 2111})
		}
		compare(t, ref, trials)
	}
}

func FuzzStream(f *testing.F) {
	for _, v := range [][]byte{{0x3b}, {0x0b, 0x04, 0x80, 1, 2, 3, 4}, {0x2c, 1, 'a', 'b', 'c', 3}, {0x1b, 0x10, 0, 0, 0x1f, 0x41, 2, 4, 1, 0}} {
		f.Add(v, byte(0))
	}
	f.Fuzz(func(t *testing.T, src []byte, step byte) {
		if len(src) > 20000 {
			return
		}
		s := CreateInstance()
		var out [433]byte
		for i := 0; i < 2000; i++ {
			end := int(step) + 1
			if end > len(src) {
				end = len(src)
			}
			n, w, r := s.DecompressStream(src[:end], out[:])
			if n < 0 || n > end || w < 0 || w > len(out) {
				t.Fatal(n, w)
			}
			src = src[n:]
			if r <= ResultSuccess || r == ResultNeedsMoreInput && len(src) == 0 {
				return
			}
			if n == 0 && w == 0 {
				t.Fatal("no progress")
			}
		}
	})
}
