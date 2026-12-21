// Copyright (c) 2013 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/crypto/proof_verifier.h in NaiveProxy v154.0.8037.49-5.

package crypto

import (
	"context"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
)

// ProofVerifyContext carries the Chromium verification flags and the
// sequence on which a pending verification must complete.
type ProofVerifyContext struct {
	CertVerifyFlags uint32
	Runner          *chromium.SingleThreadTaskRunner
}

// ProofVerifier returns a cancellation function with ERR_IO_PENDING.
// Both cancellation and completion run on the initiating sequence.
// A pending request may update outAlert on that sequence until completion.
type ProofVerifier interface {
	VerifyCertChain(ctx context.Context, hostname string, port uint16, certs [][]byte, ocsp, sct []byte, verifyContext *ProofVerifyContext, outAlert *byte, callback func(error)) (cancel func(), err error)
}
