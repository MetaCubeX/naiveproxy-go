// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/coalescing_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"context"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// base/containers/linked_list.{h,cc}, specialized for verification requests.
// The list owns a sentinel, while every attached request owns its link.
type requestLink struct {
	previous, next *requestLink
	value          *verificationRequest
}

func (n *requestLink) removeFromList() {
	n.previous.next = n.next
	n.next.previous = n.previous
	n.next = nil
	n.previous = nil
}

func (n *requestLink) insertBefore(e *requestLink) {
	if n.previous != nil || n.next != nil {
		panic("verification request is already attached")
	}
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

func (l *requestList) append(r *verificationRequest) { r.insertBefore(&l.root) }
func (l *requestList) head() *requestLink            { return l.root.next }
func (l *requestList) empty() bool                   { return l.head() == &l.root }

type verificationJob struct {
	parentVerifier   *Verifier
	params           requestParams
	verifyResult     CertVerifyResult
	pendingRequest   *internalRequest
	attachedRequests requestList
}

type verificationRequest struct {
	requestLink
	job      *verificationJob
	ctx      context.Context
	done     chan struct{}
	callback func(CertVerifyResult, error)
}

func newVerificationJob(parent *Verifier, params requestParams) *verificationJob {
	j := &verificationJob{parentVerifier: parent, params: params}
	j.attachedRequests.init()
	return j
}

func (j *verificationJob) addRequest(request *verificationRequest) {
	j.attachedRequests.append(request)
}

func (j *verificationJob) abortRequest(request *verificationRequest) {
	request.removeFromList()
	if j.attachedRequests.empty() {
		j.parentVerifier.removeJob(j)
	}
}

func (j *verificationJob) start(now func() time.Time) error {
	j.verifyResult.reset()
	var err error
	j.pendingRequest, err = j.parentVerifier.verifyMultiThreaded(j.params, &j.verifyResult, j.onVerifyComplete, now)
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

func newVerificationRequest(ctx context.Context, job *verificationJob, callback func(CertVerifyResult, error)) *verificationRequest {
	r := &verificationRequest{job: job, ctx: ctx, callback: callback}
	if ctx.Done() != nil {
		r.done = make(chan struct{})
	}
	r.requestLink.value = r
	return r
}

// CoalescingCertVerifier::Request::~Request. Clear the back pointer
// before a last AbortRequest can release the job. Caller holds verifier.mu.
func (r *verificationRequest) cancel() {
	if job := r.job; job != nil {
		r.job = nil
		r.callback = nil
		if r.done != nil {
			close(r.done)
		}
		job.abortRequest(r)
	}
}

func (r *verificationRequest) complete(err error) {
	result := r.job.verifyResult.clone()
	r.job = nil
	callback := r.callback
	r.callback = nil
	if r.done != nil {
		close(r.done)
	}
	if r.ctx.Err() == nil {
		callback(result, err)
	}
}

func (v *Verifier) watchCancellation(r *verificationRequest) {
	select {
	case <-r.done:
	case <-r.ctx.Done():
		v.mu.Lock()
		r.cancel()
		v.mu.Unlock()
	}
}

// Called with v.mu held, so a worker cannot finish before AddRequest.
func (v *Verifier) verifyCoalesced(ctx context.Context, params requestParams, now func() time.Time,
	result *CertVerifyResult, callback func(CertVerifyResult, error)) (*verificationRequest, error) {
	job := v.findJob(params)
	if job == nil {
		job = newVerificationJob(v, params)
		if err := job.start(now); err != base.ERR_IO_PENDING {
			*result = job.verifyResult.clone()
			return nil, err
		}
		if v.joinableJobs == nil {
			v.joinableJobs = make(map[[32]byte]*verificationJob)
		}
		v.joinableJobs[params.key] = job
	}
	request := newVerificationRequest(ctx, job, callback)
	job.addRequest(request)
	return request, base.ERR_IO_PENDING
}

func (v *Verifier) findJob(params requestParams) *verificationJob {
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
