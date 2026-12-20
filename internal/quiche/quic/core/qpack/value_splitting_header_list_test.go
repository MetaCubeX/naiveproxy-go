package qpack

import (
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

func TestValueSplittingHeaderList(t *testing.T) {
	var headers common.HttpHeaderBlock
	empty := newValueSplittingHeaderList(&headers, CookieCrumblingEnabled)
	first := empty.begin()
	if !first.equal(empty.end()) {
		t.Fatal("empty range has a first field")
	}

	headers.AppendValueOrAddHeader("a", "\x00one")
	headers.AppendValueOrAddHeader("a", "")
	headers.AppendValueOrAddHeader("cookie", "x=1;;  z=2;")
	headers.AppendValueOrAddHeader("b", "")
	for _, tc := range []struct {
		mode    CookieCrumbling
		cookies []string
	}{
		{CookieCrumblingEnabled, []string{"x=1", "", " z=2", ""}},
		{CookieCrumblingDisabled, []string{"x=1;;  z=2;"}},
	} {
		list := newValueSplittingHeaderList(&headers, tc.mode)
		want := []common.Header{{Name: "a"}, {Name: "a", Value: "one"}, {Name: "a"}}
		for _, value := range tc.cookies {
			want = append(want, common.Header{Name: "cookie", Value: value})
		}
		want = append(want, common.Header{Name: "b"})
		var got []common.Header
		for it, end := list.begin(), list.end(); !it.equal(end); it.next() {
			if len(got) >= len(want) {
				t.Fatal("iterator advanced past the last field")
			}
			got = append(got, it.headerField)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("cookie mode %v, got %#v, want %#v", tc.mode, got, want)
		}
	}
}
