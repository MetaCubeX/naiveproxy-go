// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/quic/crypto/proof_verifier_chromium.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
	"github.com/metacubex/naiveproxy-go/internal/net/cert"
)

type proofVerifierChromium struct {
	verifier                     *cert.Verifier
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
	proof                 *proofVerifierChromium
	hostname              string
	ocspResponse, certSCT []byte
	callback              func(error)
	certificate           *cert.X509Certificate
	nextState             proofState
}

func newProofVerifierChromium(verifier *cert.Verifier, allowedHosts map[string]struct{}, certificateTime func() time.Time) *proofVerifierChromium {
	return &proofVerifierChromium{
		verifier:                     verifier,
		hostnamesToAllowUnknownRoots: allowedHosts,
		certificateTime:              certificateTime,
	}
}

func (p *proofVerifierChromium) verifyCertChain(ctx context.Context, hostname string, certs [][]byte, ocsp, sct []byte, callback func(error)) error {
	if callback == nil {
		return base.ERR_INVALID_ARGUMENT
	}
	job := proofVerifierJob{proof: p}
	if err := job.getX509Certificate(certs); err != nil {
		return err
	}
	return job.verifyCert(ctx, hostname, ocsp, sct, callback)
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

func (j *proofVerifierJob) verifyCert(ctx context.Context, hostname string, ocsp, sct []byte, callback func(error)) error {
	j.hostname = hostname
	j.ocspResponse = bytes.Clone(ocsp)
	j.certSCT = bytes.Clone(sct)
	j.nextState = proofVerifyCert
	// A Go completion goroutine may run before DoLoop returns pending.
	j.callback = callback
	return j.doLoop(ctx, nil)
}

func (j *proofVerifierJob) doLoop(ctx context.Context, err error) error {
	for {
		state := j.nextState
		j.nextState = proofNone
		switch state {
		case proofVerifyCert:
			err = j.doVerifyCert(ctx)
		case proofVerifyCertComplete:
			err = j.doVerifyCertComplete(err)
		default:
			return base.ERR_UNEXPECTED
		}
		if err == base.ERR_IO_PENDING || j.nextState == proofNone {
			return err
		}
	}
}

func (j *proofVerifierJob) onIOComplete(ctx context.Context, result error) {
	rv := j.doLoop(ctx, result)
	if rv != base.ERR_IO_PENDING {
		cb := j.callback
		j.callback = nil
		cb(rv)
	}
}

func (j *proofVerifierJob) doVerifyCert(ctx context.Context) error {
	j.nextState = proofVerifyCertComplete
	if j.proof.verifier == nil {
		return errors.New("naive: missing certificate verifier")
	}
	result, err := j.proof.verifier.VerifyCachedCertificateAsync(ctx, j.certificate, j.hostname, j.ocspResponse, j.certSCT, j.proof.certificateTime,
		func(result cert.CertVerifyResult, err error) {
			j.result = result
			j.onIOComplete(ctx, err)
		})
	// The completion goroutine owns the verification job after a pending
	// return, including both its result and its state machine.
	if err != base.ERR_IO_PENDING {
		j.result = result
	}
	return err
}

func (j *proofVerifierJob) shouldAllowUnknownRootForHost(hostname string) bool {
	if _, ok := j.proof.hostnamesToAllowUnknownRoots[""]; ok {
		return true
	}
	_, ok := j.proof.hostnamesToAllowUnknownRoots[hostname]
	return ok
}

func (j *proofVerifierJob) doVerifyCertComplete(result error) error {
	if result == nil && !j.result.IsIssuedByKnownRoot && !j.shouldAllowUnknownRootForHost(j.hostname) {
		result = base.ERR_QUIC_CERT_ROOT_NOT_KNOWN
	}
	var code base.NetError
	if errors.As(result, &code) {
		return fmt.Errorf("Failed to verify certificate chain: %w", result)
	}
	return result
}
