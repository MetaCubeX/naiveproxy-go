// Package reference compares Chromium and QUICHE test operations with pinned C++
// implementations.
package reference

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"testing"
)

type Buffer struct{ bytes.Buffer }

func (b *Buffer) U8(v byte)            { b.WriteByte(v) }
func (b *Buffer) U32(v uint32)         { var a [4]byte; binary.LittleEndian.PutUint32(a[:], v); b.Write(a[:]) }
func (b *Buffer) U64(v uint64)         { var a [8]byte; binary.LittleEndian.PutUint64(a[:], v); b.Write(a[:]) }
func (b *Buffer) StringField(s string) { b.U32(uint32(len(s))); b.WriteString(s) }
func (b *Buffer) Data(s []byte)        { b.U32(uint32(len(s))); b.Write(s) }
func (b *Buffer) Bool(v bool) {
	if v {
		b.U8(1)
	} else {
		b.U8(0)
	}
}

type Comparison struct {
	Input, Output Buffer
	ops           []operation
}
type operation struct {
	tag     byte
	in, out int
}

func (c *Comparison) Op(tag byte) {
	c.ops = append(c.ops, operation{tag, c.Input.Len(), c.Output.Len()})
	c.Input.U8(tag)
}
func (c *Comparison) Check(t *testing.T, env, expected string) {
	t.Helper()
	got := c.Output.Bytes()
	if path := os.Getenv(env); path != "" {
		cmd := exec.Command(path)
		cmd.Stdin = bytes.NewReader(c.Input.Bytes())
		cmd.Stderr = os.Stderr
		want, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			i := 0
			for i < len(got) && i < len(want) && got[i] == want[i] {
				i++
			}
			op := sort.Search(len(c.ops), func(j int) bool { return c.ops[j].out > i }) - 1
			if op < 0 {
				t.Fatalf("unexpected first difference at offset %d", i)
			}
			a := c.ops[op]
			pos := c.Input.Len()
			if op+1 < len(c.ops) {
				pos = c.ops[op+1].in
			}
			t.Fatalf("first difference after %d/%d at operation %d (%c) bitstream byte %d, input %x Go %x C++ %x", i, len(got), op, a.tag, i-a.out, first(c.Input.Bytes()[a.in:pos], 128), first(got[i:], 64), first(want[i:], 64))
		}
		t.Logf("%d operations (%d output bytes) matched pinned C++ implementation", len(c.ops), len(got))
	}
	if sum := fmt.Sprintf("%x", sha256.Sum256(got)); sum != expected {
		t.Fatalf("%d operations digest %s, want %s", len(c.ops), sum, expected)
	}
}
func first(b []byte, n int) []byte {
	if len(b) > n {
		return b[:n]
	}
	return b
}
