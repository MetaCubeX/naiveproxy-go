package cert

import (
	"context"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// Install a pending request without scheduling a goroutine so tests can
// deliver the reply at a precise point in the coalescing lifecycle.
func attachTestWorker(job *verificationJob, stop context.CancelFunc) *internalRequest {
	job.pendingRequest = &internalRequest{callback: job.onVerifyComplete, callerResult: &job.verifyResult, stop: stop}
	return job.pendingRequest
}

func TestJoinedVerificationSurvivesFirstCancellation(t *testing.T) {
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	params := newRequestParams(CreateFromDERCertChain([][]byte{leaf}), "proxy.example", nil, nil)
	start := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())

	// Drive the worker only after joining both callers to the same job.
	job := newVerificationJob(v, params)
	v.joinableJobs = map[[32]byte]*verificationJob{params.key: job}
	worker, stop := context.WithCancel(context.Background())
	defer stop()
	pending := attachTestWorker(job, stop)
	var finished []int
	join := func(ctx context.Context, index int, now time.Time) *verificationRequest {
		t.Helper()
		_, err := v.VerifyCachedCertificateAsync(ctx, params.certificate, params.hostname, nil, nil, fixedVerificationTime(now),
			func(_ CertVerifyResult, err error) {
				if err != nil {
					t.Fatal(err)
				}
				finished = append(finished, index)
			})
		if err != base.ERR_IO_PENDING || job.attachedRequests.empty() {
			t.Fatal("request did not join the pending job", err)
		}
		return job.attachedRequests.root.previous.value
	}
	first := join(ctx, 0, start)
	secondStart := start.Add(time.Second)
	second := join(context.Background(), 1, secondStart)
	if first == second || first.job != job || second.job != job {
		t.Fatal("two jobs for identical requests")
	}
	cancel()
	pending.doVerifyOnWorkerThread(worker, v, params, procVerifyDisableNetworkFetches, fixedVerificationTime(start))
	if len(finished) != 1 || finished[0] != 1 {
		t.Fatalf("completed requests %v", finished)
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	if first.job != nil || second.job != nil || first.callback != nil || second.callback != nil {
		t.Fatal("finished request still points to a job")
	}
	if len(v.joinableJobs) != 0 || !v.cache.entries[params.key].verificationTime.Equal(secondStart) {
		t.Fatal("expected the second request's completed cache entry")
	}
}

func TestVerificationCallbacksAreOrderedAndReentrant(t *testing.T) {
	v := &Verifier{joinableJobs: make(map[[32]byte]*verificationJob)}
	leaf := &X509Certificate{CertBuffers: [][]byte{{1}}}
	params := newRequestParams(leaf, "proxy.example", nil, nil)
	job := newVerificationJob(v, params)
	v.joinableJobs[params.key] = job
	worker, cancel := context.WithCancel(context.Background())
	pending := attachTestWorker(job, cancel)
	defer cancel()
	now := time.Unix(100, 0)
	var order []int
	var requests []*verificationRequest
	for i := 0; i < 5; i++ {
		i := i
		_, err := v.VerifyCachedCertificateAsync(context.Background(), leaf, params.hostname, nil, nil, fixedVerificationTime(now), func(result CertVerifyResult, err error) {
			if job.pendingRequest != nil || pending.callback != nil || pending.callerResult != nil || pending.stop != nil {
				t.Fatal("internal request was still attached in a caller's callback")
			}
			if worker.Err() == nil || requests[i].job != nil || requests[i].previous != nil || requests[i].next != nil {
				t.Fatal("worker or request was still attached in its callback")
			}
			if err != nil || result.VerifiedCert.CertBuffers[0][0] != 1 || result.PublicKeyHashes[0][0] != 2 {
				t.Fatal("callback received a modified result")
			}
			order = append(order, i)
			result.VerifiedCert.CertBuffers[0] = []byte{9}
			result.PublicKeyHashes[0][0] = 8
			cached, err := v.VerifyCachedCertificate(context.Background(), leaf, params.hostname, nil, nil, now)
			if err != nil || cached.VerifiedCert.CertBuffers[0][0] != 1 || cached.PublicKeyHashes[0][0] != 2 {
				t.Fatal("cache was not populated before callback, or shared mutable containers")
			}
			v.mu.Lock()
			defer v.mu.Unlock()
			if i == 0 {
				requests[2].cancel()
			}
			if i == 3 {
				requests[4].cancel()
			}
		})
		if err != base.ERR_IO_PENDING {
			t.Fatalf("request completed inline: %v", err)
		}
		requests = append(requests, job.attachedRequests.root.previous.value)
	}
	pending.onJobComplete(v, CertVerifyResult{VerifiedCert: leaf, PublicKeyHashes: [][32]byte{{2}}}, nil)
	pending.onJobComplete(v, CertVerifyResult{}, base.ERR_CERT_INVALID)
	if job.verifyResult.VerifiedCert != leaf {
		t.Fatal("duplicate completion overwrote the result")
	}
	if len(order) != 3 || order[0] != 0 || order[1] != 1 || order[2] != 3 {
		t.Fatalf("callback order %v", order)
	}
	if !job.attachedRequests.empty() || len(v.joinableJobs) != 0 {
		t.Fatal("job remained registered after reentrant cancellation")
	}
}

func TestLastVerificationCancellationAbortsJob(t *testing.T) {
	v := new(Verifier)
	leaf := &X509Certificate{CertBuffers: [][]byte{{1}}}
	params := newRequestParams(leaf, "proxy.example", nil, nil)
	job := newVerificationJob(v, params)
	v.joinableJobs = map[[32]byte]*verificationJob{params.key: job}
	worker, stop := context.WithCancel(context.Background())
	defer stop()
	pending := attachTestWorker(job, stop)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err := v.VerifyCachedCertificateAsync(ctx, leaf, params.hostname, nil, nil, fixedVerificationTime(time.Unix(100, 0)),
		func(CertVerifyResult, error) { t.Error("canceled request ran callback") })
	if err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	request := job.attachedRequests.head().value
	cancel()
	select {
	case <-worker.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("worker still running after last cancellation")
	}
	pending.onJobComplete(v, CertVerifyResult{VerifiedCert: leaf}, nil)
	v.mu.Lock()
	defer v.mu.Unlock()
	if job.pendingRequest != nil || pending.callback != nil || pending.callerResult != nil || pending.stop != nil || job.verifyResult.VerifiedCert != nil {
		t.Fatal("worker retained the canceled verification or wrote a late result")
	}
	if request.job != nil || request.callback != nil || !job.attachedRequests.empty() ||
		len(v.joinableJobs) != 0 || len(v.cache.entries) != 0 {
		t.Fatal("canceled job or stale verification result retained")
	}
}

func TestCacheOverwriteAtCapacity(t *testing.T) {
	var c verificationCache
	now := time.Unix(1, 0)
	expiry := cacheValidityPeriod{now, now.Add(verificationTTL)}
	for i := 0; i < maxCacheEntries; i++ {
		c.put([32]byte{byte(i)}, cachedResult{}, now, expiry)
	}
	c.put([32]byte{1}, cachedResult{}, now, expiry)
	if _, ok := c.get([32]byte{}, now); !ok {
		t.Fatal("overwrite evicted an unrelated result")
	}
	c.put([32]byte{1, 1}, cachedResult{}, now, expiry)
	if _, ok := c.get([32]byte{}, now); ok || len(c.entries) != maxCacheEntries {
		t.Fatal("insertion did not evict the first key")
	}
}

func TestRetiredVerificationDoesNotRemoveNewJob(t *testing.T) {
	v := &Verifier{joinableJobs: make(map[[32]byte]*verificationJob)}
	ocsp, scts := []byte{3}, []byte{4}
	params := newRequestParams(&X509Certificate{CertBuffers: [][]byte{{1}, {2}}}, "proxy.example", ocsp, scts)
	ocsp[0], scts[0] = 4, 5
	if params.ocspResponse[0] != 3 || params.sctList[0] != 4 || params.flags != verifyDisableNetworkFetches {
		t.Fatal("request parameters changed after building cache key")
	}
	ctx, cancel := context.WithCancel(context.Background())
	old := newVerificationJob(v, params)
	pending := attachTestWorker(old, cancel)
	active := newVerificationJob(v, params)
	v.joinableJobs[params.key] = active
	v.removeJob(old)
	if ctx.Err() == nil || v.joinableJobs[params.key] != active {
		t.Fatal("removed a newer verification of the same certificate")
	}
	called := false
	active.addRequest(newVerificationRequest(context.Background(), active, func(CertVerifyResult, error) { called = true }))
	pending.onJobComplete(v, CertVerifyResult{VerifiedCert: params.certificate}, nil)
	if called || v.findJob(params) != active || active.attachedRequests.empty() ||
		old.verifyResult.VerifiedCert != nil || active.verifyResult.VerifiedCert != nil {
		t.Fatal("retired worker delivered a stale reply")
	}
}

func TestMultiThreadedVerifierRejectsInvalidArguments(t *testing.T) {
	v := new(Verifier)
	leaf := &X509Certificate{CertBuffers: [][]byte{{1}}}
	result := CertVerifyResult{VerifiedCert: leaf}
	callback := func(error) { t.Error("callback ran after synchronous failure") }
	v.mu.Lock()
	defer v.mu.Unlock()
	for _, tc := range []struct {
		host     string
		result   *CertVerifyResult
		callback func(error)
	}{
		{"proxy.example", nil, callback},
		{"proxy.example", &result, nil},
		{"", &result, callback},
	} {
		params := newRequestParams(leaf, tc.host, nil, nil)
		r, err := v.verifyMultiThreaded(params, tc.result, tc.callback, time.Now)
		if r != nil || err != base.ERR_INVALID_ARGUMENT || result.VerifiedCert != leaf {
			t.Fatalf("request %p, result %+v, error %v", r, result, err)
		}
	}
}

func TestVerificationCacheClockPrecision(t *testing.T) {
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	cert := CreateFromDERCertChain([][]byte{leaf})
	start := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	// Each request sees a base::Time. Compare whole microseconds at both
	// ends of the validity period, including a clock going backwards.
	for _, tc := range []struct {
		offset time.Duration
		hit    bool
	}{
		{999, false},
		{1, true},
		{verificationTTL - 1, true},
		{verificationTTL, false},
		{verificationTTL - 1, false},
		{verificationTTL - time.Microsecond, true},
	} {
		done := make(chan error, 1)
		_, err := v.VerifyCachedCertificateAsync(context.Background(), cert, "proxy.example", nil, nil,
			fixedVerificationTime(start.Add(tc.offset)), func(_ CertVerifyResult, err error) { done <- err })
		if hit := err != base.ERR_IO_PENDING; hit != tc.hit {
			t.Errorf("offset %v, cache hit %t, want %t", tc.offset, hit, tc.hit)
		}
		if err == base.ERR_IO_PENDING {
			err = <-done
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestEmptyHostnameVerificationCompletesInline(t *testing.T) {
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	cert := CreateFromDERCertChain([][]byte{leaf})
	params := newRequestParams(cert, "", nil, nil)
	start := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	callback := make(chan error, 3)
	for _, offset := range []time.Duration{0, verificationTTL - time.Microsecond, verificationTTL} {
		result, err := v.VerifyCachedCertificateAsync(ctx, cert, "", nil, nil, fixedVerificationTime(start.Add(offset)),
			func(_ CertVerifyResult, err error) { callback <- err })
		if err == base.ERR_IO_PENDING {
			t.Fatal("empty hostname started a worker")
		}
		if err != base.ERR_INVALID_ARGUMENT || result.VerifiedCert != nil || result.CertStatus != 0 ||
			result.OCSPResult.ResponseStatus != pki.OCSPNotChecked || result.OCSPResult.RevocationStatus != pki.OCSPUnknown {
			t.Fatalf("empty hostname returned %v, result %+v", err, result)
		}
		wantStart := start
		if offset == verificationTTL {
			wantStart = start.Add(verificationTTL)
		}
		v.mu.Lock()
		entry := v.cache.entries[params.key]
		jobs := len(v.joinableJobs)
		v.mu.Unlock()
		if jobs != 0 || entry.err != base.ERR_INVALID_ARGUMENT || !entry.verificationTime.Equal(wantStart) {
			t.Fatalf("after %v: %d jobs, cached %v at %v, want %v", offset, jobs, entry.err, entry.verificationTime, wantStart)
		}
	}
	select {
	case err := <-callback:
		t.Fatalf("synchronous completion also ran callback: %v", err)
	default:
	}
}
