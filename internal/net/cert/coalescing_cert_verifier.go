// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/coalescing_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// base/containers/linked_list.{h,cc}, specialized for verification requests.
// The list owns a sentinel, while every attached request owns its link.
type requestLink struct {
	previous, next *requestLink
	value          *Request
}

func (n *requestLink) removeFromList() {
	n.previous.next = n.next
	n.next.previous = n.previous
	n.next = nil
	n.previous = nil
}

func (n *requestLink) insertBefore(e *requestLink) {
	chromium.Check(n.previous == nil, "verification request is already attached")
	chromium.Check(n.next == nil, "verification request is already attached")
	n.next = e
	n.previous = e.previous
	e.previous.next = n
	e.previous = n
}

type requestList struct {
	root requestLink
}

func (l *requestList) init() {
	l.root.previous, l.root.next = &l.root, &l.root
}

func (l *requestList) append(r *Request)  { r.insertBefore(&l.root) }
func (l *requestList) head() *requestLink { return l.root.next }
func (l *requestList) empty() bool        { return l.head() == &l.root }

type verificationJob struct {
	parentVerifier   *Verifier
	params           RequestParams
	verifyResult     CertVerifyResult
	pendingRequest   *internalRequest
	attachedRequests requestList
}

// Request is owned by the socket until completion or cancellation.
type Request struct {
	requestLink
	job          *verificationJob
	verifyResult *CertVerifyResult
	callback     func(error)
}

func newVerificationJob(parent *Verifier, params RequestParams) *verificationJob {
	j := &verificationJob{parentVerifier: parent, params: params}
	j.attachedRequests.init()
	return j
}

func (j *verificationJob) addRequest(request *Request) {
	j.attachedRequests.append(request)
}

func (j *verificationJob) abortRequest(request *Request) {
	request.removeFromList()
	if j.attachedRequests.empty() {
		j.parentVerifier.removeJob(j)
	}
}

func (j *verificationJob) start(runner *chromium.SingleThreadTaskRunner, now func() time.Time) error {
	j.verifyResult.reset()
	var err error
	j.pendingRequest, err = j.parentVerifier.verifyMultiThreaded(runner, j.params, &j.verifyResult, j.onVerifyComplete, now)
	return err
}

func (j *verificationJob) onVerifyComplete(err error) {
	j.pendingRequest = nil
	v := j.parentVerifier
	for !j.attachedRequests.empty() {
		link := j.attachedRequests.head()
		link.removeFromList()
		link.value.complete(err)
		// A callback may have canceled the last attached request.
		if v.findJob(j.params) != j {
			return
		}
	}
	v.removeJob(j)
}

func newVerificationRequest(job *verificationJob, result *CertVerifyResult, callback func(error)) *Request {
	r := &Request{job: job, verifyResult: result, callback: callback}
	r.requestLink.value = r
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

func (v *Verifier) verifyCoalesced(runner *chromium.SingleThreadTaskRunner, params RequestParams, result *CertVerifyResult,
	callback func(error), now func() time.Time) (*Request, error) {
	job := v.findJob(params)
	if job == nil {
		job = newVerificationJob(v, params)
		if err := job.start(runner, now); err != base.ERR_IO_PENDING {
			*result = job.verifyResult.clone()
			return nil, err
		}
		if v.joinableJobs == nil {
			v.joinableJobs = make(map[[32]byte]*verificationJob)
		}
		v.joinableJobs[params.key] = job
	}
	request := newVerificationRequest(job, result, callback)
	job.addRequest(request)
	return request, base.ERR_IO_PENDING
}

func (v *Verifier) findJob(params RequestParams) *verificationJob {
	return v.joinableJobs[params.key]
}

func (v *Verifier) removeJob(job *verificationJob) {
	// A canceled job can finish after a fresh job with the same key has started.
	if v.joinableJobs[job.params.key] == job {
		delete(v.joinableJobs, job.params.key)
	}
	if job.pendingRequest != nil {
		job.pendingRequest.detach()
		job.pendingRequest = nil
	}
}
