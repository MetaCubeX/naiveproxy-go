// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/crypto/proof_verifier_chromium.cc in NaiveProxy v154.0.8037.49-5.

// Package crypto connects the QUIC proof verifier to Chromium certificate verification.
package crypto

import (
	"context"
	"errors"
	"fmt"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
	qcrypto "github.com/metacubex/naiveproxy-go/internal/quiche/quic/core/crypto"
)

type proofVerifierChromium struct {
	certVerifier                 *cert.Verifier
	hostnamesToAllowUnknownRoots map[string]struct{}
	certificateTime              func() time.Time
}

type quicCertChainError string

func (e quicCertChainError) Error() string { return string(e) }
func (e quicCertChainError) Unwrap() error { return base.ERR_CERT_INVALID }

type proofState uint8

const (
	proofNone proofState = iota
	proofVerifyCert
	proofVerifyCertComplete
)

type proofVerifierJob struct {
	result                cert.CertVerifyResult
	proofVerifier         *proofVerifierChromium
	verifier              *cert.Verifier
	certVerifierRequest   *cert.Request
	hostname              string
	ocspResponse, certSCT []byte
	callback              func(error)
	certificate           *cert.X509Certificate
	certVerifyFlags       uint32
	nextState             proofState
	runner                *chromium.SingleThreadTaskRunner
}

func (j *proofVerifierJob) verifyCertChain(ctx context.Context, hostname string, certs [][]byte, ocsp, sct []byte, callback func(error)) error {
	if j.nextState != proofNone {
		return errors.New("Certificate is already set and VerifyCertChain has begun")
	}
	j.result = cert.NewCertVerifyResult()
	if err := j.getX509Certificate(certs); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return j.verifyCert(hostname, ocsp, sct, callback)
}

func (j *proofVerifierJob) getX509Certificate(certs [][]byte) error {
	if len(certs) == 0 {
		j.result.CertStatus = cert.CERT_STATUS_INVALID
		return quicCertChainError("Failed to create certificate chain. Certs are empty.")
	}
	j.certificate = cert.CreateFromDERCertChain(certs)
	if j.certificate == nil {
		j.result.CertStatus = cert.CERT_STATUS_INVALID
		return quicCertChainError("Failed to create certificate chain")
	}
	return nil
}

func (j *proofVerifierJob) verifyCert(hostname string, ocsp, sct []byte, callback func(error)) error {
	j.hostname = hostname
	// DoVerifyCert runs inline. Its RequestParams owns the copies needed
	// by an asynchronous verifier, including after the handshake is gone.
	j.ocspResponse = ocsp
	j.certSCT = sct
	j.nextState = proofVerifyCert
	switch rv := j.doLoop(nil); rv {
	case nil:
		return nil
	case base.ERR_IO_PENDING:
		j.callback = callback
		return base.ERR_IO_PENDING
	default:
		return rv
	}
}

func (j *proofVerifierJob) doLoop(lastResult error) error {
	rv := lastResult
	for {
		state := j.nextState
		j.nextState = proofNone
		switch state {
		case proofVerifyCert:
			rv = j.doVerifyCert(rv)
		case proofVerifyCertComplete:
			rv = j.doVerifyCertComplete(rv)
		default:
			rv = base.ERR_UNEXPECTED
		}
		if rv == base.ERR_IO_PENDING || j.nextState == proofNone {
			return rv
		}
	}
}

func (j *proofVerifierJob) onIOComplete(result error) {
	rv := j.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		callback := j.callback
		j.callback = nil
		callback(rv)
	}
}

func (j *proofVerifierJob) doVerifyCert(_ error) error {
	j.nextState = proofVerifyCertComplete
	if j.verifier == nil {
		return errors.New("naive: missing certificate verifier")
	}
	params := cert.NewRequestParams(j.certificate, j.hostname, j.certVerifyFlags, j.ocspResponse, j.certSCT)
	j.ocspResponse, j.certSCT = nil, nil
	var err error
	j.certVerifierRequest, err = j.verifier.Verify(j.runner, params, &j.result, j.onIOComplete, j.proofVerifier.certificateTime)
	return err
}

func (j *proofVerifierJob) shouldAllowUnknownRootForHost(hostname string) bool {
	if _, ok := j.proofVerifier.hostnamesToAllowUnknownRoots[""]; ok {
		return true
	}
	_, ok := j.proofVerifier.hostnamesToAllowUnknownRoots[hostname]
	return ok
}

func (j *proofVerifierJob) doVerifyCertComplete(result error) error {
	j.certVerifierRequest = nil
	if result == nil && !j.result.IsIssuedByKnownRoot && !j.shouldAllowUnknownRootForHost(j.hostname) {
		result = base.ERR_QUIC_CERT_ROOT_NOT_KNOWN
	}
	var code base.NetError
	if errors.As(result, &code) {
		return fmt.Errorf("Failed to verify certificate chain: %w", result)
	}
	return result
}

// NewProofVerifierChromium takes ownership of the partition's hostname set.
func NewProofVerifierChromium(certVerifier *cert.Verifier, allowedHosts map[string]struct{}, certificateTime func() time.Time) qcrypto.ProofVerifier {
	return &proofVerifierChromium{
		certVerifier:                 certVerifier,
		hostnamesToAllowUnknownRoots: allowedHosts,
		certificateTime:              certificateTime,
	}
}

func (p *proofVerifierChromium) VerifyCertChain(ctx context.Context, hostname string, _ uint16, certs [][]byte, ocsp, sct []byte, verifyContext *qcrypto.ProofVerifyContext, _ *byte, callback func(error)) (func(), error) {
	if verifyContext == nil {
		return nil, errors.New("Missing context")
	}
	if callback == nil {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	job := proofVerifierJob{
		proofVerifier:   p,
		verifier:        p.certVerifier,
		certVerifyFlags: verifyContext.CertVerifyFlags,
		runner:          verifyContext.Runner,
	}
	rv := job.verifyCertChain(ctx, hostname, certs, ocsp, sct, callback)
	if rv == base.ERR_IO_PENDING {
		// The pending request keeps the job alive until completion or cancellation.
		return job.certVerifierRequest.Cancel, rv
	}
	return nil, rv
}
