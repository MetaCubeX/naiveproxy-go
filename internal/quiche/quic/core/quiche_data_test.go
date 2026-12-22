package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type referenceCases struct{ in, got []string }

func (r *referenceCases) check(input string, expected ...any) {
	r.in = append(r.in, input)
	r.got = append(r.got, fmt.Sprintln(expected...))
}
func (r *referenceCases) run(t *testing.T, expectedDigest string) {
	t.Helper()
	actual := strings.Join(r.got, "")
	if path := os.Getenv("QUICHE_QUIC_REFERENCE"); path != "" {
		p := exec.Command(path)
		p.Stdin = strings.NewReader(strings.Join(r.in, "\n") + "\n")
		p.Stderr = os.Stderr
		out, err := p.Output()
		if err != nil {
			if index := bytes.Count(out, []byte{'\n'}); index < len(r.in) {
				t.Fatalf("%v at input %d %q", err, index, r.in[index])
			}
			t.Fatal(err)
		}
		lines := strings.Split(string(out), "\n")
		if len(lines) != len(r.in)+1 {
			t.Fatalf("C++ yielded %d lines, expected %d", len(lines)-1, len(r.in))
		}
		t.Logf("comparing %d cases against QUICHE", len(r.in))
		errors := 0
		for i, l := range r.got {
			if lines[i]+"\n" != l {
				t.Errorf("input %q: Go %q QUICHE %q", r.in[i], l, lines[i]+"\n")
				errors++
				if errors > 10 {
					return
				}
			}
		}
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(actual)))
	if digest != expectedDigest {
		t.Errorf("%d cases, result digest %q", len(r.in), digest)
	}
}

func TestWriteRandomBytesReservesThenCommits(t *testing.T) {
	src := bytes.NewReader([]byte("abc"))
	rand := &QuicheRandom{secure: src}
	w := newWriter(make([]byte, 4))
	if w.writeRandomBytes(rand, 5) || src.Len() != 3 || w.Length() != 0 {
		t.Fatal("consumed entropy before checking available space")
	}
	if !w.writeRandomBytes(rand, 2) || string(w.Data()) != "ab" {
		t.Fatal("unexpected random bytes", w.Data())
	}
	if w.writeRandomBytes(rand, 2) || w.Length() != 2 {
		t.Fatal("committed a short read", w.Length())
	}
}
func bit(v bool) int {
	if v {
		return 1
	}
	return 0
}
func hexStr(b []byte) string {
	if len(b) == 0 {
		return "-"
	}
	return hex.EncodeToString(b)
}
func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, e := hex.DecodeString(strings.Join(strings.Fields(s), ""))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestDataReaderWriter(t *testing.T) {
	var rc referenceCases
	values := []uint64{0, 1, 2, 62, 63, 64, 65, 1<<14 - 1, 1 << 14, 1<<14 + 1, 1<<30 - 1, 1 << 30, 1<<30 + 1, 1<<62 - 1}
	rand := rand.New(rand.NewSource(42))
	for j := 0; j < 80; j++ {
		values = append(values, rand.Uint64()>>(rand.Intn(61)+2))
	}
	for _, v := range values {
		for _, force := range []int{0, 1, 2, 4, 8} {
			for cap := 0; cap <= 8; cap++ {
				var scratch [8]byte
				w := newWriter(scratch[:cap])
				var ok bool
				if force != 0 {
					ok = w.WriteVarInt62WithForcedLength(v, force)
				} else {
					ok = w.WriteVarInt62(v)
				}
				rc.check(fmt.Sprint("V ", v, " ", cap, " ", force), bit(ok), w.Length(), hex.EncodeToString(w.Data()))
				if !ok || cap < 8 {
					continue
				}
				if force == 0 && !bytes.Equal(WriteVarInt(nil, v), w.Data()) {
					t.Fatal("WriteVarInt failed")
				}
				for n := 0; n <= w.Length(); n++ {
					in := w.Data()[:n]
					r := newReader(in)
					u := uint64(42)
					size := r.PeekVarInt62Length()
					readOK := r.ReadVarInt62(&u)
					rc.check("R "+hexStr(in), bit(readOK), u, size, r.BytesRemaining())
					got, err := ReadVarInt(bytes.NewReader(in))
					if n == 0 && err != io.EOF || n > 0 && n < w.Length() && err != io.ErrUnexpectedEOF || n == w.Length() && (err != nil || got != v) {
						t.Fatalf("stream decode %x got %d %v", in, got, err)
					}
				}
			}
		}
	}
	for _, v := range []uint64{1 << 62, ^uint64(0)} {
		if WriteVarInt([]byte{1, 2}, v) != nil {
			t.Fatal("overflowing varint accepted")
		}
	}
	rc.run(t, "ce2d43cde79c82aa9180a6695554a2e80c4f53b532b2f4c7bf17e6c7325e8157")
}
func TestCursor(t *testing.T) {
	for b := 0; b < 65536; b++ {
		var buf [2]byte
		w := newWriter(buf[:])
		w.WriteUInt16(uint16(b))
		r := newReader(buf[:])
		var v uint64
		if !r.readUFloat16(&v) {
			t.Fatal("ufloat")
		}
		var back [2]byte
		w = newWriter(back[:])
		if !w.writeUFloat16(v) || back != buf {
			t.Fatalf("round trip ufloat %x -> %d -> %x", buf, v, back)
		}
	}
	data := make([]byte, 33)
	w := newWriter(data)
	if !w.writeConnectionID("") || !w.writeLengthPrefixedConnectionID("\x00x\x00") || !w.WriteBytesToUInt64(3, 0x11223344) || !w.WriteTag(0x64636261) || !w.WriteStringPiece16([]byte("ok")) {
		t.Fatal("write")
	}
	w.WritePadding()
	if w.Seek(1) || w.WritePaddingBytes(1) || w.WriteUInt8(1) || w.WriteStringPiece16(make([]byte, 65536)) {
		t.Fatal("past end")
	}
	r := newReader(data)
	var id connectionID
	var num uint32
	var b []byte
	if !r.readLengthPrefixedConnectionID(&id) || id.String() != "007800" || !r.ReadUInt24(&num) || num != 0x223344 || !r.ReadTag(&num) || num != 0x64636261 || !r.ReadStringPiece16(&b) || string(b) != "ok" {
		t.Fatal("read")
	}
	if !r.TruncateRemaining(1) || r.readConnectionID(&id, 2) || r.BytesRemaining() != 1 || r.ReadUInt32(&num) || !r.IsDoneReading() {
		t.Fatal("cursor")
	}
}
