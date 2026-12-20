package crypto

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
)

func testCacheKey(i int) ServerID {
	return NewServerID(fmt.Sprintf("proxy%d.example", i), 443)
}

func TestServerIDCacheKey(t *testing.T) {
	for _, host := range []string{"proxy.example", "2001:db8::1", "[2001:db8::1]", ""} {
		id := NewServerID(host, 65535)
		if id.Host != host || id.Port != 65535 || id.cacheKey != host+":65535" {
			t.Fatalf("server ID %+v", id)
		}
	}
}

type testTransportParameters []byte

func (p testTransportParameters) Clone() TransportParameters {
	return testTransportParameters(bytes.Clone(p))
}

func (p testTransportParameters) Equal(other TransportParameters) bool {
	q := other.(testTransportParameters)
	return bytes.Equal(p, q) || bytes.Equal(p, []byte{4, 2, 0x40, 1}) && bytes.Equal(q, []byte{4, 1, 1})
}

func TestQUICSessionCache(t *testing.T) {
	var c ClientSessionCache
	k := testCacheKey(1)
	first, second, third := new(ssl.Session), new(ssl.Session), new(ssl.Session)
	tp, state, token := testTransportParameters{4, 1, 1}, []byte{3}, []byte{5}
	c.OnNewTokenReceived(k, token)
	if c.cache.order.Len() != 0 {
		t.Fatal("created entry for token without session")
	}
	c.Insert(k, first, tp, state)
	c.OnNewTokenReceived(k, token)
	c.OnNewTokenReceived(k, nil)
	tp[0], state[0], token[0] = 99, 99, 99
	entry := c.cache.entries[k.cacheKey].Value.(*cacheEntry)
	if entry.params.(testTransportParameters)[0] != 4 || entry.applicationState[0] != 3 || entry.token[0] != 5 {
		t.Fatal("cached mutable caller memory")
	}
	c.Insert(k, second, testTransportParameters{4, 2, 0x40, 1}, []byte{3})
	if entry.sessions != [2]*ssl.Session{second, first} {
		t.Fatal("failed to merge equivalent transport parameters")
	}
	c.ClearEarlyData(k)
	c.Insert(k, third, testTransportParameters{4, 1, 1}, []byte{3})
	if entry.popSession() != third || entry.popSession() != second || entry.popSession() != nil {
		t.Fatal("wrong QUIC ticket order")
	}
	c.Insert(k, first, testTransportParameters{4, 1, 1}, nil)
	c.Insert(k, second, testTransportParameters{4, 1, 1}, []byte{})
	entry = c.cache.entries[k.cacheKey].Value.(*cacheEntry)
	if entry.sessions[1] != nil || entry.token != nil {
		t.Fatal("reused absent application state as empty")
	}
	c.Insert(k, third, testTransportParameters{4, 1, 2}, []byte{})
	if c.cache.entries[k.cacheKey].Value.(*cacheEntry).sessions[1] != nil {
		t.Fatal("retained ticket for different peer parameters")
	}
	c.Lookup(k, 1)
	if c.cache.order.Len() != 0 {
		t.Fatal("retained expired session")
	}
	for i := 0; i <= defaultMaxEntries; i++ {
		c.Insert(testCacheKey(i), first, tp, nil)
	}
	if c.cache.order.Len() != defaultMaxEntries || c.cache.entries[testCacheKey(0).cacheKey] != nil {
		t.Fatal("QUIC LRU eviction")
	}
}

func TestQUICLRUCacheOrder(t *testing.T) {
	var c quicLRUCache
	for i := 0; i < defaultMaxEntries; i++ {
		c.insert(testCacheKey(i).cacheKey, new(cacheEntry))
	}
	first, second := testCacheKey(0).cacheKey, testCacheKey(1).cacheKey
	if c.order.Front() != c.entries[first] || c.lookup(first) != c.order.Back() {
		t.Fatal("lookup did not move the first server to the back")
	}
	c.insert(testCacheKey(defaultMaxEntries).cacheKey, new(cacheEntry))
	if c.lookup(second) != nil || c.lookup(first) == nil {
		t.Fatal("evicted a recently used server")
	}
	replacement := new(cacheEntry)
	c.insert(first, replacement)
	if c.order.Len() != defaultMaxEntries || c.order.Back().Value != replacement || c.entries[first] != c.order.Back() {
		t.Fatal("overwriting an existing server created a duplicate or evicted an unrelated entry")
	}
}
