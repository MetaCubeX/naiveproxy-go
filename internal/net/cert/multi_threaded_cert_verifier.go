// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/multi_threaded_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"context"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func (r *internalRequest) doVerifyOnWorkerThread(ctx context.Context, v *Verifier, params requestParams, flags uint32, now func() time.Time) {
	result, err := v.verify(ctx, params.certificate, params.hostname, params.ocspResponse, params.sctList, flags, now)
	r.onJobComplete(v, result, err)
}

// MultiThreadedCertVerifier::InternalRequest. A worker can outlive the
// coalescing job. Only the request retains its callback and result slot.
type internalRequest struct {
	callback     func(error)
	callerResult *CertVerifyResult
	stop         context.CancelFunc
}

// detach invalidates the worker's reply under v.mu, in place of destroying
// the C++ request and its weak pointers. Go can also stop work cooperatively.
func (r *internalRequest) detach() {
	r.callback = nil
	r.callerResult = nil
	r.stop()
	r.stop = nil
}

func (r *internalRequest) start(v *Verifier, params requestParams, now func() time.Time) {
	var flags uint32
	if params.flags&verifyDisableNetworkFetches != 0 {
		flags |= procVerifyDisableNetworkFetches
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	go r.doVerifyOnWorkerThread(ctx, v, params, flags, now)
}

func (r *internalRequest) onJobComplete(v *Verifier, result CertVerifyResult, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if r.callback == nil {
		return
	}
	callback, callerResult := r.callback, r.callerResult
	r.detach()
	*callerResult = result
	callback(err)
}

// Called with v.mu held. The verifier configuration is immutable, so there
// is no separate list of requests to disconnect on verifier replacement.
func (v *Verifier) verifyMultiThreaded(params requestParams, result *CertVerifyResult, callback func(error), now func() time.Time) (*internalRequest, error) {
	if params.certificate == nil {
		panic("missing certificate in verification request")
	}
	if callback == nil || result == nil || params.hostname == "" {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	request := &internalRequest{callback: callback, callerResult: result}
	request.start(v, params, now)
	return request, base.ERR_IO_PENDING
}
