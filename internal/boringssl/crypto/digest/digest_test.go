package digest

import (
	"bytes"
	"testing"
)

func TestDigestContext(t *testing.T) {
	var ctx Context
	var out [MaxMDSize + 1]byte
	if ctx.Update(nil) || ctx.FinalEx(out[:], nil) || ctx.InitEx(nil) || Size(nil) != 0 {
		t.Fatal("uninitialized or invalid digest accepted")
	}
	for _, md := range []*MD{SHA1(), SHA256(), SHA256(), SHA512(), SHA512_256(), SHA224(), SHA384()} {
		data := []byte{byte(md.Type()), 2, 3}
		var want [MaxMDSize]byte
		var n int
		if !Digest(data, want[:], &n, md) || n != Size(md) {
			t.Fatalf("digest size for NID %d", md.Type())
		}
		out[n] = 0xa5
		if !ctx.InitEx(md) || !ctx.Update(data) || ctx.FinalEx(out[:n-1], nil) ||
			!ctx.FinalEx(out[:n], nil) || !bytes.Equal(out[:n], want[:n]) || out[n] != 0xa5 {
			t.Fatalf("short output or reset at NID %d", md.Type())
		}
		if ctx.Update(nil) || ctx.FinalEx(out[:], nil) {
			t.Fatal("reused a finalized digest before reinitializing")
		}
	}
	if !ctx.Init(SHA256()) || !ctx.Final(out[:], nil) || ctx != (Context{}) {
		t.Fatal("EVP_DigestFinal retained the context")
	}
}

func TestDigestCopyEx(t *testing.T) {
	var src, dst Context
	if (*Context)(nil).Get0MD() != nil || dst.CopyEx(nil) || dst.CopyEx(&src) {
		t.Fatal("uninitialized input accepted")
	}
	prefix := bytes.Repeat([]byte{0xa5}, 157)
	for _, md := range []*MD{SHA1(), SHA224(), SHA256(), SHA384(), SHA512(), SHA512_256()} {
		if !src.InitEx(md) || !src.Update(prefix) || src.CopyEx(&src) ||
			!dst.CopyEx(&src) || dst.Get0MD() != md || !dst.Update([]byte{1}) || !src.Update([]byte{2}) {
			t.Fatalf("copy for NID %d", md.Type())
		}
		for i, ctx := range []*Context{&dst, &src} {
			want := md.HashFunc()()
			want.Write(prefix)
			want.Write([]byte{byte(i + 1)})
			out := make([]byte, Size(md))
			if !ctx.FinalEx(out, nil) || !bytes.Equal(out, want.Sum(nil)) || ctx.Get0MD() != md {
				t.Fatalf("shared state for NID %d", md.Type())
			}
		}
	}
}

func TestDigestCopyLifecycle(t *testing.T) {
	var src, dst, empty Context
	var out [MaxMDSize]byte
	if !dst.InitEx(SHA256()) || !dst.Update([]byte("prefix")) ||
		dst.CopyEx(&empty) || dst.CopyEx(&dst) || !dst.Update([]byte("suffix")) ||
		!dst.FinalEx(out[:], nil) {
		t.Fatal("failed copy interrupted an active destination")
	}
	want := SHA256().HashFunc()()
	want.Write([]byte("prefixsuffix"))
	if !bytes.Equal(want.Sum(nil), out[:want.Size()]) {
		t.Fatal("failed copy changed the destination")
	}
	if !src.InitEx(SHA384()) || !src.FinalEx(out[:], nil) ||
		!dst.CopyEx(&src) || dst.Get0MD() != SHA384() ||
		dst.Update(nil) || dst.CopyAndFinal(out[:], nil) {
		t.Fatal("copying after FinalEx must retain the method without reactivating it")
	}
	if !dst.InitEx(SHA384()) || !dst.Final(out[:], nil) || dst.Get0MD() != nil || src.CopyEx(&dst) {
		t.Fatal("Final must clear the digest method")
	}
}

func TestMethodTable(t *testing.T) {
	for _, md := range []*MD{SHA1(), SHA224(), SHA256(), SHA384(), SHA512(), SHA512_256()} {
		if md == nil || GetDigestByNID(md.Type()) != md || md.init == nil ||
			Size(md) != md.init().Size() || md.HashFunc()().Size() != md.mdSize {
			t.Fatalf("digest method for NID %d", md.Type())
		}
		var ctx, copied Context
		if !ctx.InitEx(md) || ctx.md != md || !ctx.Update([]byte("prefix")) || !copied.CopyEx(&ctx) ||
			copied.md != md || copied.hash == ctx.hash {
			t.Fatalf("digest method or state copy for NID %d", md.Type())
		}
		var out [MaxMDSize]byte
		if !copied.FinalEx(out[:], nil) || copied.Get0MD() != md || !ctx.Update([]byte("suffix")) ||
			!ctx.FinalEx(out[:], nil) {
			t.Fatalf("digest finalization for NID %d", md.Type())
		}
		want := md.HashFunc()()
		want.Write([]byte("prefixsuffix"))
		if !bytes.Equal(want.Sum(nil), out[:md.mdSize]) {
			t.Fatalf("finalizing a copy changed original state for NID %d", md.Type())
		}
	}
	for _, nid := range []NID{NIDMD4, NIDMD5, NIDMD5SHA1} {
		md := GetDigestByNID(nid)
		if md.Type() != nid || Size(md) != 0 || md.HashFunc() != nil || new(Context).InitEx(md) {
			t.Fatalf("legacy digest NID %d", nid)
		}
	}
	for _, nid := range []NID{Undef, -1, 123456} {
		md := GetDigestByNID(nid)
		if md != nil || md.Type() != Undef || Size(md) != 0 || md.HashFunc() != nil {
			t.Fatalf("unknown digest NID %d", nid)
		}
	}
}

func TestCopyAndFinal(t *testing.T) {
	var ctx Context
	var out [MaxMDSize]byte
	n := -1
	if (*Context)(nil).CopyAndFinal(out[:], &n) || ctx.CopyAndFinal(out[:], &n) || n != -1 {
		t.Fatal("uninitialized digest produced a snapshot")
	}
	for _, md := range []*MD{SHA1(), SHA224(), SHA256(), SHA384(), SHA512(), SHA512_256()} {
		if !ctx.InitEx(md) || ctx.CopyAndFinal(out[:Size(md)-1], nil) {
			t.Fatalf("initialization or short output for NID %d", md.Type())
		}
		want := md.HashFunc()()
		for _, text := range []string{"first", "second"} {
			want.Write([]byte(text))
			if !ctx.Update([]byte(text)) {
				t.Fatalf("snapshot consumed digest NID %d", md.Type())
			}
			for j := 0; j < 2; j++ {
				if !ctx.CopyAndFinal(out[:], &n) || n != Size(md) || !bytes.Equal(out[:n], want.Sum(nil)) {
					t.Fatalf("wrong snapshot for NID %d", md.Type())
				}
			}
		}
		if !ctx.FinalEx(out[:], nil) || ctx.CopyAndFinal(out[:], nil) {
			t.Fatalf("snapshot after finalization for NID %d", md.Type())
		}
	}
}
