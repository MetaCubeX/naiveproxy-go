// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/third_party/quiche/src/quiche/quic/core/tls_client_handshaker.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"context"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	bssl "github.com/metacubex/naiveproxy-go/internal/boringssl/ssl"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

// VerifyCertChain forwards the chain, OCSP response and SCTs supplied by
// BoringSSL. The QUIC core owns the pending callback and cancellation.
func (p *proofVerifierChromium) bindVerifyCertChain(hostname string) qcrypto.VerifyPeerAsync {
	return func(ctx context.Context, runner *chromium.SingleThreadTaskRunner, chain [][]byte, ocsp, scts []byte, callback func(error)) (func(), error) {
		request, err := p.verifyCertChain(ctx, runner, hostname, chain, ocsp, scts, callback)
		if err == base.ERR_IO_PENDING {
			return request.Cancel, bssl.ErrWantCertificateVerify
		}
		return nil, err
	}
}
