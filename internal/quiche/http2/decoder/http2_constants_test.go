package decoder

import "testing"

func TestInvalidHTTP2HeaderSet(t *testing.T) {
	headers := GetInvalidHttp2HeaderSet()
	for _, name := range []string{"Connection", "HOST", "keep-alive", "pROxy-connection", "Transfer-Encoding", ""} {
		if !headers.Contains(name) {
			t.Errorf("missing invalid header %q", name)
		}
	}
	for _, name := range []string{"upgrade", ":status", "te", "transfer-encoding ", "Keep-alive"} {
		if headers.Contains(name) {
			t.Errorf("unexpected invalid header %q", name)
		}
	}
}
