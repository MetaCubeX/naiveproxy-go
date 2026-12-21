// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/coalescing_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

type coalescingCertVerifier struct {
	verifier     multiThreadedCertVerifier
	joinableJobs map[requestKey]*verificationJob
}

type verificationJob struct {
	parentVerifier   *coalescingCertVerifier
	params           RequestParams
	verifyResult     CertVerifyResult
	pendingRequest   *internalRequest
	attachedRequests chromium.LinkedList[Request]
}

// Request is owned by the socket until completion or cancellation.
type Request struct {
	chromium.LinkNode[Request]
	job          *verificationJob
	verifyResult *CertVerifyResult
	callback     func(error)
}

func newVerificationJob(parent *coalescingCertVerifier, params RequestParams) *verificationJob {
	j := &verificationJob{parentVerifier: parent, params: params}
	j.attachedRequests.Init()
	return j
}

// CoalescingCertVerifier::Job::~Job releases attached requests before
// the underlying verification request is destroyed.
func (j *verificationJob) destroy() {
	for !j.attachedRequests.Empty() {
		link := j.attachedRequests.Head()
		link.RemoveFromList()
		link.Value.onJobAbort()
	}
	if j.pendingRequest != nil {
		j.pendingRequest.detach()
		j.pendingRequest = nil
	}
}

func (j *verificationJob) addRequest(request *Request) {
	j.attachedRequests.Append(&request.LinkNode)
}

func (j *verificationJob) abortRequest(request *Request) {
	request.RemoveFromList()
	if j.attachedRequests.Empty() {
		j.parentVerifier.removeJob(j)
	}
}

func (j *verificationJob) start(underlyingVerifier *multiThreadedCertVerifier, runner *chromium.SingleThreadTaskRunner, now func() time.Time) error {
	j.verifyResult.reset()
	var err error
	j.pendingRequest, err = underlyingVerifier.verify(runner, j.params, &j.verifyResult, j.onVerifyComplete, now)
	return err
}

func (j *verificationJob) onVerifyComplete(err error) {
	j.pendingRequest = nil
	v := j.parentVerifier
	for !j.attachedRequests.Empty() {
		link := j.attachedRequests.Head()
		link.RemoveFromList()
		link.Value.complete(err)
		// A callback may have canceled the last attached request.
		if v.findJob(j.params) != j {
			return
		}
	}
	v.removeJob(j)
}

func newVerificationRequest(job *verificationJob, result *CertVerifyResult, callback func(error)) *Request {
	r := &Request{job: job, verifyResult: result, callback: callback}
	r.LinkNode.Value = r
	return r
}

// Cancel implements CoalescingCertVerifier::Request::~Request. Clear the
// back pointer before a last AbortRequest can release the job.
func (r *Request) Cancel() {
	if job := r.job; job != nil {
		r.job = nil
		r.verifyResult = nil
		r.callback = nil
		job.abortRequest(r)
	}
}

func (r *Request) complete(err error) {
	*r.verifyResult = r.job.verifyResult.clone()
	r.job = nil
	r.verifyResult = nil
	callback := r.callback
	r.callback = nil
	callback(err)
}

func (r *Request) onJobAbort() {
	r.job = nil
	r.callback = nil
	r.verifyResult = nil
}

func (v *coalescingCertVerifier) verify(runner *chromium.SingleThreadTaskRunner, params RequestParams, result *CertVerifyResult,
	callback func(error), now func() time.Time) (*Request, error) {
	job := v.findJob(params)
	if job == nil {
		job = newVerificationJob(v, params)
		if err := job.start(&v.verifier, runner, now); err != base.ERR_IO_PENDING {
			*result = job.verifyResult.clone()
			return nil, err
		}
		if v.joinableJobs == nil {
			v.joinableJobs = make(map[requestKey]*verificationJob)
		}
		v.joinableJobs[params.key] = job
	}
	request := newVerificationRequest(job, result, callback)
	job.addRequest(request)
	return request, base.ERR_IO_PENDING
}

func (v *coalescingCertVerifier) findJob(params RequestParams) *verificationJob {
	return v.joinableJobs[params.key]
}

func (v *coalescingCertVerifier) removeJob(job *verificationJob) {
	// A canceled job can finish after a fresh job with the same key has started.
	if v.joinableJobs[job.params.key] == job {
		delete(v.joinableJobs, job.params.key)
	}
	job.destroy()
}
