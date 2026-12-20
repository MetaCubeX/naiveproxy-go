// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/caching_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"context"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxCacheEntries = 256
const verificationTTL = 1800 * time.Second

// VerifyCachedCertificateAsync follows CachingCertVerifier::Verify. Cache hits
// and synchronous errors complete inline. Only ERR_IO_PENDING arranges a
// callback. Cancellation detaches this request without canceling other callers
// of the same job. A nil clock uses base::Time::Now. A test clock is
// also read by the worker, even if the initiating request is canceled.
func (v *Verifier) VerifyCachedCertificateAsync(ctx context.Context, cert *X509Certificate, hostname string,
	ocspResponse, sctList []byte, now func() time.Time, callback func(CertVerifyResult, error)) (CertVerifyResult, error) {
	if err := ctx.Err(); err != nil {
		return newCertVerifyResult(), err
	}
	if callback == nil {
		return newCertVerifyResult(), base.ERR_INVALID_ARGUMENT
	}
	if cert == nil || len(cert.CertBuffers) == 0 {
		result := newCertVerifyResult()
		result.CertStatus = CERT_STATUS_INVALID
		return result, base.ERR_CERT_INVALID
	}
	params := newRequestParams(cert, hostname, ocspResponse, sctList)
	if now == nil {
		now = chromium.TimeNow
	}
	v.mu.Lock()
	if cachedEntry, ok := v.cache.get(params.key, now().Truncate(time.Microsecond)); ok {
		v.mu.Unlock()
		return cachedEntry.result.clone(), cachedEntry.err
	}

	startTime := now().Truncate(time.Microsecond)
	key := params.key
	cachingCallback := func(result CertVerifyResult, err error) {
		v.onRequestFinished(ctx, key, startTime, callback, result, err)
	}
	result := newCertVerifyResult()
	request, err := v.verifyCoalesced(ctx, params, now, &result, cachingCallback)
	if err != base.ERR_IO_PENDING {
		v.addResultToCache(key, startTime, result, err)
	}
	v.mu.Unlock()
	if request != nil && request.done != nil {
		go v.watchCancellation(request)
	}
	return result, err
}

type cachedResult struct {
	err    error
	result CertVerifyResult
}

type cacheValidityPeriod struct {
	verificationTime, expirationTime time.Time
}

func (p cacheValidityPeriod) valid(now time.Time) bool {
	return !now.Before(p.verificationTime) && now.Before(p.expirationTime)
}

func (v *Verifier) onRequestFinished(ctx context.Context, key [32]byte, startTime time.Time,
	callback func(CertVerifyResult, error), result CertVerifyResult, err error) {
	v.addResultToCache(key, startTime, result, err)
	// The callback can synchronously use the cached entry or cancel a
	// different request attached to the same job.
	v.mu.Unlock()
	defer v.mu.Lock()
	if ctx.Err() == nil {
		callback(result, err)
	}
}

func (v *Verifier) addResultToCache(key [32]byte, startTime time.Time, verifyResult CertVerifyResult, err error) {
	// kCacheCertVerification is enabled. Neither config nor roots can change.
	cached := cachedResult{err: err, result: verifyResult.clone()}
	v.cache.put(key, cached, startTime, cacheValidityPeriod{startTime, startTime.Add(verificationTTL)})
}
