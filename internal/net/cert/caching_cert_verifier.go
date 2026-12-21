// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/caching_cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

const maxCacheEntries = 256
const verificationTTL = 1800 * time.Second

// Verifier is Chromium's CachingCertVerifier. Its cache and the
// underlying coalescing verifier live on the client's network sequence.
type Verifier struct {
	verifier coalescingCertVerifier
	cache    certVerificationCache
}

type certVerificationCache = base.ExpiringCache[requestKey, cachedResult, cacheValidityPeriod]

func newCachingCertVerifier(verifier coalescingCertVerifier) *Verifier {
	return &Verifier{
		verifier: verifier,
		cache:    base.NewExpiringCache[requestKey, cachedResult](maxCacheEntries, cacheExpirationFunctor),
	}
}

// Verify and Request.Cancel run on the client's network sequence. Only
// ERR_IO_PENDING transfers the result slot and callback to a live request.
// The optional clock is also sampled on the verification worker.
func (v *Verifier) Verify(runner *chromium.SingleThreadTaskRunner, params RequestParams, result *CertVerifyResult,
	callback func(error), now func() time.Time) (*Request, error) {
	if result == nil || callback == nil {
		return nil, base.ERR_INVALID_ARGUMENT
	}
	if params.certificate == nil || len(params.certificate.CertBuffers) == 0 {
		result.CertStatus = CERT_STATUS_INVALID
		return nil, base.ERR_CERT_INVALID
	}
	if now == nil {
		now = chromium.TimeNow
	}
	if cachedEntry := v.cache.Get(params.key, newCacheValidityPeriod(now().Truncate(time.Microsecond))); cachedEntry != nil {
		*result = cachedEntry.result.clone()
		return nil, cachedEntry.err
	}

	startTime := now().Truncate(time.Microsecond)
	key := params.key
	cachingCallback := func(err error) {
		v.onRequestFinished(key, startTime, callback, result, err)
	}
	request, err := v.verifier.verify(runner, params, result, cachingCallback, now)
	if err != base.ERR_IO_PENDING {
		v.addResultToCache(key, startTime, *result, err)
	}
	return request, err
}

type cachedResult struct {
	err    error
	result CertVerifyResult
}

type cacheValidityPeriod struct {
	verificationTime, expirationTime time.Time
}

func newCacheValidityPeriod(now time.Time) cacheValidityPeriod {
	return cacheValidityPeriod{now, now}
}

func cacheExpirationFunctor(now, expiration cacheValidityPeriod) bool {
	return !now.verificationTime.Before(expiration.verificationTime) &&
		now.verificationTime.Before(expiration.expirationTime)
}

func (v *Verifier) onRequestFinished(key requestKey, startTime time.Time,
	callback func(error), result *CertVerifyResult, err error) {
	v.addResultToCache(key, startTime, *result, err)
	// The callback can synchronously use the cached entry or cancel a
	// different request attached to the same job.
	callback(err)
}

func (v *Verifier) addResultToCache(key requestKey, startTime time.Time, verifyResult CertVerifyResult, err error) {
	// kCacheCertVerification is enabled. Neither config nor roots can change.
	cached := cachedResult{err: err, result: verifyResult.clone()}
	v.cache.Put(key, cached, newCacheValidityPeriod(startTime), cacheValidityPeriod{startTime, startTime.Add(verificationTTL)})
}
