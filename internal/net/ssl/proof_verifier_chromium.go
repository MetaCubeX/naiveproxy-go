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

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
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
	runner                *chromium.SingleThreadTaskRunner
	certVerifierRequest   *cert.Request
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

func (p *proofVerifierChromium) verifyCertChain(ctx context.Context, runner *chromium.SingleThreadTaskRunner, hostname string, certs [][]byte, ocsp, sct []byte, callback func(error)) (*cert.Request, error) {
	if callback == nil {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	job := proofVerifierJob{proof: p, runner: runner}
	if err := job.getX509Certificate(certs); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	rv := job.verifyCert(hostname, ocsp, sct, callback)
	return job.certVerifierRequest, rv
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
	j.ocspResponse = bytes.Clone(ocsp)
	j.certSCT = bytes.Clone(sct)
	j.nextState = proofVerifyCert
	rv := j.doLoop(nil)
	if rv == base.ERR_IO_PENDING {
		j.callback = callback
	}
	return rv
}

func (j *proofVerifierJob) doLoop(err error) error {
	for {
		state := j.nextState
		j.nextState = proofNone
		switch state {
		case proofVerifyCert:
			err = j.doVerifyCert()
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

func (j *proofVerifierJob) onIOComplete(result error) {
	rv := j.doLoop(result)
	if rv != base.ERR_IO_PENDING {
		cb := j.callback
		j.callback = nil
		cb(rv)
	}
}

func (j *proofVerifierJob) doVerifyCert() error {
	j.nextState = proofVerifyCertComplete
	if j.proof.verifier == nil {
		return errors.New("naive: missing certificate verifier")
	}
	params := cert.NewRequestParams(j.certificate, j.hostname, j.ocspResponse, j.certSCT)
	var err error
	j.certVerifierRequest, err = j.proof.verifier.Verify(j.runner, params, &j.result, j.onIOComplete, j.proof.certificateTime)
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
