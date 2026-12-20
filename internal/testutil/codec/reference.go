// Package codec runs compression test vectors against optional reference codecs.
package codec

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

type Sample struct {
	Data                 []byte
	Level, Window, Flags int
}
type Trial struct {
	Src               []byte
	Win, Chunk, Space int
}

func Add32(b []byte, values ...int) []byte {
	for _, v := range values {
		b = binary.LittleEndian.AppendUint32(b, uint32(v))
	}
	return b
}
func Reference(t *testing.T, ref string, input []byte) []byte {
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

func Pattern(n, mask int) []byte {
	data := make([]byte, n)
	state := uint32(1)
	for i := range data {
		state ^= state << 13
		state ^= state >> 17
		state ^= state << 5
		data[i] = byte(int(state) & mask)
	}
	return data
}

func Encode(t *testing.T, ref string, items []Sample, name string) [][]byte {
	t.Helper()
	var b []byte
	if ref != "" {
		for _, s := range items {
			b = Add32(append(b, 'C'), len(s.Data))
			b = append(b, s.Data...)
			b = Add32(b, s.Level, s.Window, s.Flags)
		}
		b = Reference(t, ref, b)
	}
	if name != "" {
		if ref != "" && os.Getenv("WRITE_CODEC_SAMPLES") == "1" {
			if err := os.MkdirAll("testdata", 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(name, b, 0644); err != nil {
				t.Fatal(err)
			}
		}
		saved, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		if ref != "" && !bytes.Equal(saved, b) {
			t.Fatal("upstream re-encoding differs")
		}
		b = saved
	}
	result := make([][]byte, len(items))
	for i := range items {
		n := int(binary.LittleEndian.Uint32(b))
		result[i] = b[4 : 4+n : 4+n]
		b = b[4+n:]
	}
	if len(b) > 0 {
		t.Fatal("trailing data after samples")
	}
	return result
}

type Stream interface {
	Step(src, dst []byte) (consumed, written int, done bool, code []int)
}

func Compare(t *testing.T, ref string, trials []Trial, newStream func(int) Stream) string {
	t.Helper()
	var want *[]byte
	if ref != "" {
		var b []byte
		for _, x := range trials {
			b = Add32(append(b, 'D'), len(x.Src))
			b = append(b, x.Src...)
			b = Add32(b, x.Win, x.Chunk, x.Space)
		}
		records := Reference(t, ref, b)
		want = &records
	}
	hash := sha256.New()
	steps := 0
	for i, x := range trials {
		steps += trace(t, i, x, hash, want, newStream(x.Win))
	}
	if want != nil && len(*want) != 0 {
		t.Fatalf("%d extra bytes", len(*want))
	}
	t.Logf("%d streams, %d steps", len(trials), steps)
	return fmt.Sprintf("%x", hash.Sum(nil))
}
func trace(t *testing.T, idx int, x Trial, hash io.Writer, ref *[]byte, s Stream) int {
	t.Helper()
	dst := make([]byte, x.Space)
	pos, total := 0, 0
	var record []byte
	for step := 0; ; step++ {
		end := pos + x.Chunk
		if end > len(x.Src) {
			end = len(x.Src)
		}
		n, w, done, code := s.Step(x.Src[pos:end], dst)
		if n < 0 || n > end-pos || w < 0 || w > len(dst) {
			t.Fatalf("%d, %d: %d %d out of range", idx, step, n, w)
		}
		record = Add32(record[:0], code...)
		record = Add32(record, n, w)
		record = append(record, dst[:w]...)
		if ref != nil {
			b := *ref
			if !bytes.HasPrefix(b, record) {
				values := make([]int, len(code)+2)
				for i := range values {
					if len(b) < 4 {
						break
					}
					values[i] = int(int32(binary.LittleEndian.Uint32(b)))
					b = b[4:]
				}
				t.Fatalf("sample=%d len=%d window=%d chunk=%d cap=%d step=%d pos=%d out=%d Go=%v used=%d written=%d C=%v", idx, len(x.Src), x.Win, x.Chunk, x.Space, step, pos, total, code, n, w, values)
			}
			*ref = b[len(record):]
		}
		hash.Write(record)
		pos += n
		total += w
		if done || n == 0 && w == 0 {
			return step + 1
		}
		if total > 32<<20 {
			t.Fatalf("oversized trace %d, %d", idx, step)
		}
	}
}
