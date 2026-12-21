// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/multi_threaded_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"context"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type multiThreadedCertVerifier struct {
	verifyProc *certVerifyProcBuiltin
}

func doVerifyOnWorkerThread(ctx context.Context, verifyProc *certVerifyProcBuiltin, params RequestParams, flags uint32, now func() time.Time) (CertVerifyResult, error) {
	return verifyProc.verify(ctx, params.certificate, params.hostname, params.ocspResponse, params.sctList, flags, now)
}

// MultiThreadedCertVerifier::InternalRequest. A worker can outlive the
// coalescing job. Only the request retains its callback and result slot.
type internalRequest struct {
	callback     func(error)
	callerResult *CertVerifyResult
	stop         context.CancelFunc
}

// detach invalidates the pending reply on the network sequence, like destroying
// the C++ request and its weak pointers. Go can also stop work cooperatively.
func (r *internalRequest) detach() {
	r.callback = nil
	r.callerResult = nil
	r.stop()
	r.stop = nil
}

func (r *internalRequest) start(verifyProc *certVerifyProcBuiltin, runner *chromium.SingleThreadTaskRunner, params RequestParams, now func() time.Time) {
	var flags uint32
	if params.flags&VerifyDisableNetworkFetches != 0 {
		flags |= procVerifyDisableNetworkFetches
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.stop = cancel
	// PostTaskAndReplyWithResult returns to the sequence that called Verify.
	runner.RunBlocking(func() {
		result, err := doVerifyOnWorkerThread(ctx, verifyProc, params, flags, now)
		runner.PostTask(func() { r.onJobComplete(result, err) })
	})
}

func (r *internalRequest) onJobComplete(result CertVerifyResult, err error) {
	if r.callback == nil {
		return
	}
	callback, callerResult := r.callback, r.callerResult
	r.detach()
	*callerResult = result
	callback(err)
}

// The verifier configuration is immutable, so there
// is no separate list of requests to disconnect on verifier replacement.
func (v *multiThreadedCertVerifier) verify(runner *chromium.SingleThreadTaskRunner, params RequestParams, result *CertVerifyResult, callback func(error), now func() time.Time) (*internalRequest, error) {
	chromium.Check(params.certificate != nil, "missing certificate in verification request")
	if callback == nil || result == nil || params.hostname == "" {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	request := &internalRequest{callback: callback, callerResult: result}
	request.start(v.verifyProc, runner, params, now)
	return request, base.ERR_IO_PENDING
}
