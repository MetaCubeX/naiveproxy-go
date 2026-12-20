package der

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"math/rand"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func testInputs() []Input {
	var data []Input
	for _, s := range []string{
		"", "491231235959Z", "500101000000Z", "000229235960Z", "010229000000Z", "19000229000000Z",
		"20000229000000Z", "20000101000000+0000", "20500101000000Z", "20240229235960Z", "20240229235961Z",
		"99991231235959Z", "00000101000000Z", "20240431000000Z", "20231301000000Z", "20230800000000Z",
		"20241231240000Z", "20241231236000Z", "20240101000000ZX", "2024010Z100000Z", "\x00\x41\x00\xff",
		"\x00\x01\xf6\x00", "\x00\x00\xff\xff", "\xd8\x00", "\xff\xff", "\x00\xff\xff\xff\xff\xff\xff\xff\xff",
	} {
		data = append(data, Input(s))
	}
	for i := 0; i < 256; i++ {
		data = append(data, Input{byte(i)}, Input{byte(i), 1, 0x80, 2, 1, 0xff}, Input{3, 2, byte(i), 0x80})
	}
	rng := rand.New(rand.NewSource(8037))
	for i := 0; i < 2048; i++ {
		b := make([]byte, rng.Intn(48))
		rng.Read(b)
		if i%2 == 0 {
			b = append([]byte{2, byte(len(b))}, b...)
		}
		data = append(data, b)
	}
	return data
}
func flag(ok bool) int {
	if ok {
		return 1
	}
	return 0
}
func parseTrace(data Input) string {
	var w strings.Builder
	var b bool
	ok := ParseBool(data, &b)
	fmt.Fprintf(&w, "%d%d", flag(ok), flag(b))
	ok = ParseBoolRelaxed(data, &b)
	fmt.Fprintf(&w, "%d%d", flag(ok), flag(b))
	ok = IsValidInteger(data, &b)
	fmt.Fprintf(&w, "%d%d;", flag(ok), flag(b))
	u, v := uint64(37), uint8(39)
	ok = ParseUint64(data, &u)
	fmt.Fprintf(&w, "%d,%d;", flag(ok), u)
	ok = ParseUint8(data, &v)
	fmt.Fprintf(&w, "%d,%d;", flag(ok), v)
	bits, ok := ParseBitString(data)
	fmt.Fprint(&w, flag(ok))
	if ok {
		fmt.Fprint(&w, bits.UnusedBits())
		for i := uint(0); i < 17; i++ {
			fmt.Fprint(&w, flag(bits.AssertsBit(i)))
		}
	}
	w.WriteByte(';')
	for _, fn := range []func(Input, *GeneralizedTime) bool{ParseUTCTime, ParseGeneralizedTime} {
		var t GeneralizedTime
		ok = fn(data, &t)
		fmt.Fprintf(&w, "%d,%d,%d,%d,%d,%d,%d,%d;", flag(ok), t.Year, t.Month, t.Day, t.Hours, t.Minutes, t.Seconds, flag(t.InUTCTimeRange()))
	}
	for _, fn := range []func(Input, *string) bool{ParseIA5String, ParseVisibleString, ParsePrintableString, ParseTeletexStringAsLatin1, ParseUniversalString, ParseBmpString} {
		s := "?"
		ok = fn(data, &s)
		fmt.Fprintf(&w, "%d%x;", flag(ok), s)
	}
	for i := 0; i < 5; i++ {
		p := NewParser(data)
		var out Input
		var tag bs.Tag
		present := false
		switch i {
		case 0:
			ok = p.PeekTagAndValue(&tag, &out)
		case 1:
			ok = p.ReadTag(bs.Integer, &out)
		case 2:
			ok = p.ReadOptionalTag(bs.Integer, &out, &present)
		case 3:
			ok = p.ReadRawTLV(&out)
		case 4:
			ok = p.ReadTagAndValue(&tag, &out)
		}
		fmt.Fprintf(&w, "%d%d,%d,%d,%x;", flag(ok), flag(present), tag, len(p.RemainingBytes()), out)
		advanced := p.Advance()
		fmt.Fprintf(&w, "%d,%d;", flag(advanced), len(p.RemainingBytes()))
	}
	return w.String()
}
func TestDERReference(t *testing.T) {
	inputs := testInputs()
	var lines []string
	if path := os.Getenv("BORINGSSL_DER_REFERENCE"); path != "" {
		var stdin bytes.Buffer
		for _, b := range inputs {
			fmt.Fprintf(&stdin, "x%x\n", b)
		}
		cmd := exec.Command(path)
		cmd.Stdin = &stdin
		cmd.Stderr = os.Stderr
		output, err := cmd.Output()
		if err != nil {
			t.Fatal(err)
		}
		lines = strings.Split(strings.TrimSuffix(string(output), "\n"), "\n")
		if len(lines) != len(inputs) {
			t.Fatalf("got %d reference lines for %d inputs", len(lines), len(inputs))
		}
	}
	hash := sha256.New()
	for i, b := range inputs {
		line := parseTrace(b)
		if lines != nil && line != lines[i] {
			t.Fatalf("input %x\nGo   %s\nC++  %s", b, line, lines[i])
		}
		fmt.Fprintln(hash, line)
	}
	got := fmt.Sprintf("%x", hash.Sum(nil))
	t.Logf("%d inputs, SHA256 %s", len(inputs), got)
	if got != "ab4517675fcc2659b48344043a640ccef6ab36bc43d8d981d007d05072e270f4" {
		t.Fatal("different from pinned BoringSSL DER trace")
	}
}
func TestParserSequence(t *testing.T) {
	var b, c bs.CBB
	b.Init(16)
	b.AddASN1(&c, bs.Sequence)
	c.AddASN1Uint64(128)
	c.AddASN1Uint64(300)
	c.AddASN1Element(bs.BitString, []byte{7, 128})
	c.AddASN1Element(bs.GeneralizedTime, []byte("20241231235960Z"))
	c.AddASN1Element(bs.Null, nil)
	if !b.Flush() {
		t.Fatal("sequence")
	}
	parser := NewParser(b.Data())
	var seq Parser
	if parser.ReadConstructed(bs.Boolean, &seq) || !parser.ReadSequence(&seq) || parser.HasMore() {
		t.Fatal("bad sequence")
	}
	var small uint8
	var num uint64
	var present bool
	if !seq.SkipOptionalTag(bs.Boolean, &present) || present || !seq.ReadUint8(&small) || small != 128 || !seq.ReadUint64(&num) || num != 300 {
		t.Fatal("wrong integer")
	}
	v, ok := seq.ReadBitString()
	if !ok || v.Bytes().Front() != 128 || !v.AssertsBit(0) || v.AssertsBit(1) {
		t.Fatal("bits")
	}
	var g GeneralizedTime
	if !seq.ReadGeneralizedTime(&g) || g.Seconds != 60 || !seq.SkipTag(bs.Null) || seq.HasMore() {
		t.Fatal("date or end")
	}
}
func TestOrder(t *testing.T) {
	a, b := Input{1, 2, 3}, Input{1, 2, 4}
	if !a.Less(b) || b.Less(a) || !a.NotEqual(b.First(2)) || !a.Subspan(1, 2).Equal(a.Last(2)) || !a.First(2).Less(a) {
		t.Fatal("input order")
	}
	prev := GeneralizedTime{2024, 1, 1, 0, 0, 0}
	for _, next := range []GeneralizedTime{{2024, 1, 1, 0, 0, 1}, {2024, 1, 1, 0, 1, 0}, {2024, 1, 1, 1, 0, 0}, {2024, 1, 2, 0, 0, 0}, {2024, 2, 1, 0, 0, 0}, {2025, 1, 1, 0, 0, 0}} {
		if !prev.LessEqual(next) || !next.Greater(prev) || !next.GreaterEqual(next) {
			t.Fatal("date order")
		}
		prev = next
	}
}

func TestInputBounds(t *testing.T) {
	// Span::first and Span::subspan check the input length even when the
	// backing allocation also contains the following element.
	in := Input{1, 2, 3, 4}[:2]
	for _, view := range []Input{in.First(1), in.Subspan(0, 1), in.Last(1), in.Subspan(2, 0)} {
		if cap(view) != len(view) {
			t.Fatalf("view %x has spare capacity", view)
		}
	}
	for _, tc := range []struct {
		name string
		view func() Input
	}{
		{"first", func() Input { return in.First(3) }},
		{"offset", func() Input { return in.Subspan(3, 0) }},
		{"length", func() Input { return in.Subspan(1, 2) }},
		{"last", func() Input { return in.Last(3) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Error("out-of-range view accepted")
				}
			}()
			_ = tc.view()
		})
	}
}
