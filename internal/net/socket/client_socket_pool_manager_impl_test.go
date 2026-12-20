package socket

import (
	"sync"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func TestPoolManager(t *testing.T) {
	proxy := base.NewProxyChain([]base.ProxyServer{
		base.NewProxyServer(base.SchemeHTTPS, base.HostPortPair{Host: "proxy.test", Port: 443}),
	})
	for _, tc := range []struct {
		chain base.ProxyChain
		limit int
		group int
	}{
		{base.DirectProxyChain(), 256, 6},
		{proxy, 128, 6},
	} {
		m := NewPoolManager(testRunner(t), PoolLimits{})
		m.CloseIdleSockets()
		if m.pool != nil {
			t.Fatal("cleanup created the first pool")
		}
		p := m.GetSocketPool(tc.chain)
		if p.socketSoftCap != tc.limit || p.maxSocketsPerGroup != tc.group || p.usedIdleSocketTimeout != 300*time.Second {
			t.Fatalf("unexpected defaults %d %d %v", p.socketSoftCap, p.maxSocketsPerGroup, p.usedIdleSocketTimeout)
		}
		if p != m.GetSocketPool(tc.chain) {
			t.Fatal("different pools for one chain")
		}
		s := new(poolSocket)
		s.idle.Store(true)
		p.addIdleSocket(s, p.getOrCreateGroup(preamble(1)))
		m.CloseIdleSockets()
		if s.closed.Load() != 1 {
			t.Fatal("retained an idle socket")
		}
		noPoolSockets(t, p)
		m.Close()
		if m.GetSocketPool(tc.chain) != nil {
			t.Fatal("created a pool after shutdown")
		}
	}

	m := NewPoolManager(testRunner(t), PoolLimits{})
	m.MaxSocketsPerProxyChain = 2
	m.UsedIdleSocketTimeout = time.Minute
	var pools [20]*Pool
	var wg sync.WaitGroup
	for i := range pools {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			m.runner.Call(func() { pools[i] = m.GetSocketPool(proxy) })
		}(i)
	}
	wg.Wait()
	defer m.Close()
	for _, p := range pools {
		if p != pools[0] || p.maxSocketsPerGroup != 2 || p.usedIdleSocketTimeout != time.Minute {
			t.Fatal("concurrent requests lost the proxy pool or its limits")
		}
	}
}
