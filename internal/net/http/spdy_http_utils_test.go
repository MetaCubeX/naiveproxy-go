package http

import (
	"reflect"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
	"github.com/metacubex/naiveproxy-go/internal/testutil/headerblock"
)

func TestSpdyHeadersToHttpResponse(t *testing.T) {
	block := new(common.HttpHeaderBlock)
	var response responseInfo
	if err := spdyHeadersToHttpResponse(block, &response); err != base.ERR_INCOMPLETE_HTTP2_HEADERS || response.headers != nil || response.wasFetchedViaSpdy {
		t.Fatalf("missing :status gave %v, %v", response, err)
	}
	block.Insert(":status", "201 Created")
	block.Insert(":version", "invalid")
	for _, value := range []string{"", "first", "", "", "last", ""} {
		block.AppendValueOrAddHeader("x-repeated", value)
	}
	block.Insert("cookie", "a")
	block.AppendValueOrAddHeader("cookie", "b")
	err := spdyHeadersToHttpResponse(block, &response)
	if err != nil || !response.wasFetchedViaSpdy || response.headers.StatusLine != "HTTP/1.1 201 Created" || response.headers.HasHeader(":version") {
		t.Fatalf("status line or pseudo-header conversion: %v, %v", response, err)
	}
	if got := response.headers.headerValuesForTest("x-repeated"); !reflect.DeepEqual(got, []string{"", "first", "", "", "last", ""}) {
		t.Fatalf("split field values %q", got)
	}
	if got := response.headers.headerValuesForTest("cookie"); !reflect.DeepEqual(got, []string{"a; b"}) {
		t.Fatalf("cookie %q", got)
	}

	original := response.headers
	block.Insert("content-disposition", "a\x00b")
	block.Insert("location", "a\x00b")
	if err = spdyHeadersToHttpResponse(block, &response); err != base.ERR_RESPONSE_HEADERS_MULTIPLE_LOCATION {
		t.Fatal(err)
	}
	block.Insert("location", "a\x00a")
	if err = spdyHeadersToHttpResponse(block, &response); err != base.ERR_RESPONSE_HEADERS_MULTIPLE_CONTENT_DISPOSITION {
		t.Fatal(err)
	}
	if response.headers != original || !response.wasFetchedViaSpdy {
		t.Fatal("converting invalid headers changed the previous response")
	}
	block.Insert("content-disposition", "b\x00b")
	if err = spdyHeadersToHttpResponse(block, &response); err != nil {
		t.Fatal(err)
	}
}

func TestCreateSpdyHeadersFromHttpRequest(t *testing.T) {
	headers := new(common.HttpHeaderBlock)
	info := &requestInfo{method: "CONNECT"}
	createSpdyHeadersFromHttpRequest(info, RequestHeaders{
		{"Host", "ignored"}, {"", "ignored"}, {":path", "ignored"},
		{"Connection", "ignored"}, {"Proxy-Connection", "ignored"},
		{"Transfer-Encoding", "chunked"}, {"X-Test", "one"}, {"TE", "trailers"},
	}, headers)
	got := headerblock.Consolidated(headers)
	if len(got) != 4 || got[0] != (common.Header{Name: ":method", Value: "CONNECT"}) ||
		got[1].Name != ":authority" || got[2] != (common.Header{Name: "x-test", Value: "one"}) ||
		got[3] != (common.Header{Name: "te", Value: "trailers"}) {
		t.Fatal(got)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate name was accepted")
		}
	}()
	createSpdyHeadersFromHttpRequest(info, RequestHeaders{{"X-Test", "one"}, {"x-test", "two"}}, new(common.HttpHeaderBlock))
}
