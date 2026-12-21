// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/quic_session_pool.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http3

import (
	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/quic"
	"github.com/metacubex/naiveproxy-go/internal/net/ssl"
)

const maxRecentCryptoConfigs = 100

// SessionUsage is always kProxy. Unlike a session key this key does
// not contain a server ID. The ticket cache is indexed by that ID.
type quicCryptoClientConfigKey struct {
	networkAnonymizationKey base.NetworkAnonymizationKey
	proxyChain              base.ProxyChain
}

func newQuicCryptoClientConfigKey(key quic.SessionKey) quicCryptoClientConfigKey {
	return quicCryptoClientConfigKey{key.NetworkAnonymizationKey, key.ProxyChain}
}

type quicCryptoClientConfigOwner struct {
	key     quicCryptoClientConfigKey
	numRefs int
	config  *ssl.QUICCryptoConfig
	pool    *SessionPool
}

func newQuicCryptoClientConfigOwner(key quicCryptoClientConfigKey, hostnamesToAllowUnknownRoots map[string]struct{}, pool *SessionPool) *quicCryptoClientConfigOwner {
	return &quicCryptoClientConfigOwner{
		key:    key,
		config: pool.sslClientContext.NewQUICCryptoConfig(hostnamesToAllowUnknownRoots),
		pool:   pool,
	}
}

func (o *quicCryptoClientConfigOwner) addRef() { o.numRefs++ }

func (o *quicCryptoClientConfigOwner) releaseRef() {
	chromium.Check(o.numRefs > 0, "QUIC crypto configuration has no outstanding references")
	o.numRefs--
}

// Both a pool job and the session it creates retain a handle. All
// transitions between the active and recent maps run on the same sequence.
type cryptoClientConfigHandle struct {
	owner *quicCryptoClientConfigOwner
}

func newCryptoClientConfigHandle(owner *quicCryptoClientConfigOwner) cryptoClientConfigHandle {
	owner.addRef()
	return cryptoClientConfigHandle{owner}
}

func (h cryptoClientConfigHandle) release() {
	h.owner.releaseRef()
	if h.owner.numRefs == 0 {
		h.owner.pool.onAllCryptoClientRefReleased(h.owner)
	}
}

func (h cryptoClientConfigHandle) getConfig() *ssl.QUICCryptoConfig {
	return h.owner.config
}

func (s *SessionPool) createCryptoConfigHandle(key quicCryptoClientConfigKey) cryptoClientConfigHandle {
	// PartitionConnectionsByNetworkIsolationKey is enabled in NaiveProxy.
	if owner := s.activeCryptoConfigMap[key]; owner != nil {
		return newCryptoClientConfigHandle(owner)
	}

	if iter := s.recentCryptoConfigMap.Peek(key); iter != nil {
		owner := iter.Value
		s.activeCryptoConfigMap[key] = owner
		s.recentCryptoConfigMap.Erase(iter)
		return newCryptoClientConfigHandle(owner)
	}

	hostnamesToAllowUnknownRoots := hostsFromSchemeHostPorts(s.originsToForceQUICOn)
	owner := newQuicCryptoClientConfigOwner(key, hostnamesToAllowUnknownRoots, s)
	s.activeCryptoConfigMap[key] = owner
	return newCryptoClientConfigHandle(owner)
}

func (s *SessionPool) onAllCryptoClientRefReleased(owner *quicCryptoClientConfigOwner) {
	s.recentCryptoConfigMap.Put(owner.key, owner)
	delete(s.activeCryptoConfigMap, owner.key)
}
