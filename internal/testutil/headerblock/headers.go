package headerblock

import "github.com/metacubex/naiveproxy-go/internal/quiche/common"

func Get(h common.Headers, name string) string {
	lower := common.ToLower(name)
	for _, e := range h {
		if common.ToLower(e.Name) == lower {
			return e.Value
		}
	}
	return ""
}

func New(headers common.Headers) *common.HttpHeaderBlock {
	b := new(common.HttpHeaderBlock)
	for _, h := range headers {
		b.AppendValueOrAddHeader(h.Name, h.Value)
	}
	return b
}

// Consolidated corresponds to iterating the block as name/value pairs.
func Consolidated(b *common.HttpHeaderBlock) common.Headers {
	out := make(common.Headers, 0, b.Len())
	for it := b.Begin(); it != b.End(); it.Next() {
		out = append(out, it.Header())
	}
	return out
}
