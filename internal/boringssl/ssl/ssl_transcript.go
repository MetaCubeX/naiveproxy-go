// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_transcript.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/buf"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/hkdf"
)

// transcript follows SSLTranscript. It retains raw handshake bytes only
// until the negotiated digest is known and no more PSK binders are needed.
type transcript struct {
	buffer []byte
	hash   digest.Context
}

func (t *transcript) init() {
	*t = transcript{buffer: make([]byte, 0)}
}

func (t *transcript) initHash(c *cipherSuite) bool {
	md := c.handshakeDigest()
	if md != digest.Undef && t.digest() == md {
		return true
	}
	return t.hashBuffer(&t.hash, md)
}

func (t *transcript) hashBuffer(ctx *digest.Context, md digest.NID) bool {
	if !ctx.InitEx(md) {
		return false
	}
	return ctx.Update(t.buffer)
}

func (t *transcript) freeBuffer()        { t.buffer = nil }
func (t *transcript) digestLen() int     { return digest.Size(t.digest()) }
func (t *transcript) digest() digest.NID { return t.hash.Get0MD() }

func (t *transcript) updateForHelloRetryRequest() bool {
	if t.buffer != nil {
		t.buffer = t.buffer[:0]
	}
	old := t.getHash()
	if old == nil {
		return false
	}
	header := [4]byte{mtMessageHash, 0, 0, byte(len(old))}
	if !t.hash.InitEx(t.digest()) || !t.addToBufferOrHash(header[:]) || !t.addToBufferOrHash(old) {
		return false
	}
	return true
}

func (t *transcript) copyToHashContext(ctx *digest.Context, md digest.NID) bool {
	if current := t.digest(); current != digest.Undef && current == md {
		return ctx.CopyEx(&t.hash)
	}
	if t.buffer != nil {
		return t.hashBuffer(ctx, md)
	}
	return false
}

func (t *transcript) update(in []byte) bool {
	return t.addToBufferOrHash(in)
}

func (t *transcript) addToBufferOrHash(in []byte) bool {
	if t.buffer != nil && !buf.Append(&t.buffer, in) {
		return false
	}
	if t.hash.Get0MD() != digest.Undef {
		t.hash.Update(in)
	}
	return true
}

func (t *transcript) getHash() []byte {
	var n int
	out := make([]byte, t.digestLen())
	if !t.hash.CopyAndFinal(out, &n) {
		return nil
	}
	return out[:n]
}

func (t *transcript) getFinishedMAC(secret []byte, fromServer bool) []byte {
	hash := t.getHash()
	if hash == nil {
		return nil
	}
	label := "client finished"
	if fromServer {
		label = "server finished"
	}
	return hkdf.TLS1PRF(t.digest().HashFunc(), secret, label, hash, nil, 12)
}
