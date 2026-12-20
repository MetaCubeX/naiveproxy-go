package bytestring

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/asn1"
	"io"
	"math"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func flag(b bool) int {
	if b {
		return 1
	}
	return 0
}

type example struct {
	data []byte
	v    uint64
}

func cases() []example {
	var all []example
	add := func(b []byte, v uint64) { all = append(all, example{b, v}) }
	for i, s := range []string{
		"", "00", "010100", "0101ff", "010101", "020100", "020180", "0201ff", "02020080", "0202007f", "0202ffff",
		"0202ff7f", "020900ffffffffffffffff", "020901ffffffffffffffff", "0209ffffffffffffffffff",
		"0400", "0500", "1f1e00", "1f1f00", "1f80810000", "bf81ffffff7f00", "bf828080800000", "9f00", "3000",
		"3003ff", "3003020100", "3004010100",
		"30800201010000", "308024800401aa0401bb00000000", "24800403aabbcc0401dd0000", "24800201000000",
		"24800401aa", "300524030401aa", "308100", "30820000", "3081ff", "3084ffffffff",
		"80021122", "a003020103", "a0030101ff", "a0050403112233", "a006040111040122", "020102020101020103",
		"0200010100", "0001aa", "000201", "000003010203", "80", "c080", "e08080", "eda080", "efb790", "efbfbe",
		"f09f9880", "f48fbfbf", "f4908080", "ffffffffffffffffff7f", "8180808080808080808000",
	} {
		b, e := hex.DecodeString(s)
		if e != nil {
			panic(e)
		}
		add(b, uint64(i))
	}
	for _, s := range []string{
		"0", "09", "0.0", "1.39", "1.40", "2.999.0", "2.18446744073709551535", "2.18446744073709551536",
		"2.5.29.17", "3.0", "1.2.840.113549.1.1.1", "1.2.", "1.2.03", "18446744073709551615",
		"18446744073709551616", "000101000000Z", "491231235959Z", "500101000000Z", "991231235959-2359",
		"991231235959+2400", "00000101000000+0001", "99991231235959-0001", "20000229000000Z", "19000229000000Z",
		"20241231235960Z", "20240229235959-0230", "20231231235959Zx",
	} {
		add([]byte(s), 42)
	}
	for _, v := range []uint64{
		0, 1, 30, 31, 32, 127, 128, 255, 256, 2047, 2048, 0xd800, 0xdfff, 0xfdd0, 0xfffe, 0xffff, 65536, 0x10fffd, 0x10ffff, 0x110000, math.MaxInt64, 1 << 63, math.MaxUint64,
	} {
		add([]byte{0, 0, 0, 127}, v)
	}
	for _, n := range []int{126, 127, 128, 129, 254, 255, 256, 257, 65535, 65536} {
		add(bytes.Repeat([]byte{0x31}, n), 31)
	}
	for _, d := range []int{127, 128, 129} {
		b := bytes.Repeat([]byte{0x30, 0x80}, d)
		add(append(b, make([]byte, d*2)...), 42)
	}
	for n := 0; n < 256; n++ {
		add([]byte{byte(n)}, uint64(n))
		add([]byte{byte(n), 1, byte(n)}, uint64(n))
	}
	rng := rand.New(rand.NewSource(154))
	for i := 0; i < 4096; i++ {
		b := make([]byte, rng.Intn(64))
		rng.Read(b)
		switch i % 4 {
		case 1:
			b = append([]byte{2, byte(len(b))}, b...)
		case 2:
			b = append([]byte{byte(rng.Intn(256)), 0x81, byte(len(b))}, b...)
		case 3:
			b = append([]byte{byte(len(b))}, b...)
		}
		add(b, rng.Uint64())
	}
	return all
}
func trace(x example) string {
	data, v := x.data, x.v
	var w strings.Builder
	var in, c, out CBS
	in.Init(data)
	scalar := func(ok bool, val uint64) { fmt.Fprintf(&w, "%d,%d,%d;", flag(ok), c.Len(), val) }
	u8 := func(f func(*uint8) bool) { c = in; u := uint8(41); ok := f(&u); scalar(ok, uint64(u)) }
	u16 := func(f func(*uint16) bool) { c = in; u := uint16(41); ok := f(&u); scalar(ok, uint64(u)) }
	u32 := func(f func(*uint32) bool) { c = in; u := uint32(41); ok := f(&u); scalar(ok, uint64(u)) }
	u64 := func(f func(*uint64) bool) { c = in; u := uint64(41); ok := f(&u); scalar(ok, u) }
	u8(c.GetU8)
	u16(c.GetU16)
	u16(c.GetU16LE)
	u32(c.GetU24)
	u32(c.GetU32)
	u32(c.GetU32LE)
	u64(c.GetU48)
	u64(c.GetU64)
	u64(c.GetU64LE)
	u8(c.GetLastU8)
	u64(c.GetU64Decimal)
	u64(c.GetASN1OIDComponent)
	u64(c.GetASN1Uint64)
	c = in
	signed := int64(41)
	ok := c.GetASN1Int64(&signed)
	scalar(ok, uint64(signed))
	u32(c.GetUTF8)
	u32(c.GetLatin1)
	u32(c.GetUCS2BE)
	u32(c.GetUTF32BE)
	block := func(f func(*CBS) bool) {
		c = in
		out.Init(nil)
		r := f(&out)
		fmt.Fprintf(&w, "%d,%d,%x;", flag(r), c.Len(), out.Data())
	}
	block(c.GetU8LengthPrefixed)
	block(c.GetU16LengthPrefixed)
	block(c.GetU24LengthPrefixed)
	block(func(out *CBS) bool { return c.GetUntilFirst(out, 0) })
	block(func(out *CBS) bool { return c.GetUntilFirstOf(out, "09.a") })
	block(func(out *CBS) bool { return c.GetUntilFirstNotOf(out, "09.a") })
	block(func(out *CBS) bool { return c.GetASN1(out, Integer) })
	block(func(out *CBS) bool { return c.GetASN1Element(out, Sequence) })
	for _, ber := range []bool{false, true} {
		var tag Tag
		var hdr int
		var found, indefinite bool
		block(func(out *CBS) bool {
			if ber {
				return c.GetAnyBERASN1Element(out, &tag, &hdr, &found, &indefinite)
			}
			return c.GetAnyASN1Element(out, &tag, &hdr)
		})
		fmt.Fprintf(&w, "%d,%d,%d,%d;", tag, hdr, flag(found), flag(indefinite))
	}
	var storage []byte
	block(func(out *CBS) bool { return c.ASN1BERToDER(out, &storage) })
	block(func(out *CBS) bool { return c.GetASN1ImplicitString(out, &storage, ContextSpecific, OctetString) })
	var present bool
	block(func(out *CBS) bool { return c.GetOptionalASN1OctetString(out, &present, ContextSpecific|Constructed) })
	fmt.Fprintf(&w, "%d;", flag(present))
	c = in
	val := false
	ok = c.GetASN1Bool(&val)
	scalar(ok, uint64(flag(val)))
	c = in
	var u uint64
	ok = c.GetOptionalASN1Uint64(&u, ContextSpecific|Constructed, 42)
	scalar(ok, u)
	c = in
	val = false
	ok = c.GetOptionalASN1Bool(&val, ContextSpecific|Constructed, true)
	scalar(ok, uint64(flag(val)))
	fmt.Fprintf(&w, "%d,%d%d%d%d%d%d;", in.PeekAnyASN1Tag(),
		flag(in.ContainsZeroByte()),
		flag(in.IsValidASN1Integer(nil)),
		flag(in.IsUnsignedASN1Integer()),
		flag(in.IsValidASN1OID()),
		flag(in.IsValidASN1BitString()),
		flag(in.ASN1BitStringHasBit(uint32(v%32))))
	for _, f := range []func() (string, bool){in.ASN1OIDToText, in.ASN1RelativeOIDToText} {
		s, r := f()
		if !r {
			s = "-"
		}
		w.WriteString(s + ";")
	}
	for flags := 0; flags < 4; flags++ {
		var tm asn1.TM
		var epoch int64
		if flags&2 != 0 {
			ok = in.ParseGeneralizedTime(&tm, flags&1 != 0)
		} else {
			ok = in.ParseUTCTime(&tm, flags&1 != 0)
		}
		if ok {
			asn1.TMToPosix(&tm, &epoch)
		}
		fmt.Fprintf(&w, "%d,%d;", flag(ok), epoch)
	}
	for mode := 0; mode < 10; mode++ {
		var b, child, nested CBB
		if mode == 1 {
			b.InitFixed(make([]byte, v%320))
		} else {
			b.Init(1)
		}
		switch mode {
		case 0, 1:
			ok = b.AddU24LengthPrefixed(&child) &&
				child.AddASN1(&nested, ContextSpecific|(Tag(v)&TagNumberMask)) &&
				nested.AddBytes(data) &&
				child.AddASN1Int64(int64(v)) &&
				child.AddASN1Uint64(v) &&
				b.AddASN1Bool(v&1 != 0)
		case 2:
			ok = b.AddASN1OIDFromText(string(data))
		case 3:
			ok = b.AddASN1RelativeOIDFromText(string(data))
		case 4:
			ok = b.AddU8LengthPrefixed(&child) && child.AddBytes(data)
		case 5:
			ok = b.AddBytes(data) && b.FlushASN1SetOf()
		case 6:
			ok = b.AddUTF8(uint32(v)) && b.AddUCS2BE(uint32(v)) && b.AddUTF32BE(uint32(v))
		case 7:
			ok = b.AddASN1OIDComponent(v) &&
				b.AddU16LE(uint16(v)) &&
				b.AddU32LE(uint32(v)) &&
				b.AddU64LE(v) &&
				b.AddU48(v&0xffffffffffff) &&
				b.AddU24(uint32(v)&0xffffff)
		case 8:
			ok = b.AddU24(uint32(v))
		case 9:
			ok = b.AddUTF8(uint32(v))
		}
		var buf []byte
		finished := b.Finish(&buf)
		fmt.Fprintf(&w, "%d,%d,%x;", flag(ok), flag(finished), buf)
	}
	var b, child CBB
	var reserved, der []byte
	b.Init(0)
	b.AddU16LengthPrefixed(&child)
	child.AddBytes(data)
	b.DiscardChild()
	b.AddU16LengthPrefixed(&child)
	child.Reserve(&reserved, 8)
	for i := 0; i < 8; i++ {
		reserved[i] = byte(v >> (8 * i))
	}
	child.DidWrite(8)
	child.Discard(3)
	child.AddZeros(3)
	child.AddLatin1(uint32(v))
	child.AddASN1OctetString(data)
	n := b.FinishI2D(&der)
	fmt.Fprintf(&w, "%d,%x;", n, der)
	return w.String()
}
func TestBoringSSL(t *testing.T) {
	examples := cases()
	var reference *bufio.Reader
	var cmd *exec.Cmd
	if path := os.Getenv("BORINGSSL_REFERENCE"); path != "" {
		var input bytes.Buffer
		for _, x := range examples {
			fmt.Fprintf(&input, "%d x%x\n", x.v, x.data)
		}
		cmd = exec.Command(path)
		cmd.Stdin = &input
		cmd.Stderr = os.Stderr
		r, err := cmd.StdoutPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if cmd.ProcessState == nil {
				cmd.Process.Kill()
				cmd.Wait()
			}
		}()
		reference = bufio.NewReader(r)
	}
	digest := sha256.New()
	for i, x := range examples {
		line := trace(x) + "\n"
		if reference != nil {
			want, err := reference.ReadString('\n')
			if err != nil {
				t.Fatalf("reference at %d: %v", i, err)
			}
			if line != want {
				a, b := strings.Split(line, ";"), strings.Split(want, ";")
				for j := range a {
					if j >= len(b) {
						break
					}
					if a[j] != b[j] {
						t.Fatalf("case %d input %.48x v=%d field %d: Go %.100s, C++ %.100s", i, x.data, x.v, j, a[j], b[j])
					}
				}
				t.Fatalf("case %d: different field count", i)
			}
		}
		io.WriteString(digest, line)
	}
	if reference != nil {
		if _, err := reference.ReadByte(); err != io.EOF {
			t.Fatal("trailing reference output", err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	got := fmt.Sprintf("%x", digest.Sum(nil))
	t.Logf("%d inputs, SHA256 %s", len(examples), got)
	if got != "f55f9b30582edd9a501f4cbd5d2f3edd02bace2c43a2576d70202ef6dabb2149" {
		t.Fatal("different from pinned BoringSSL trace")
	}
}
