package cert

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// At the verifier's microsecond precision these two hits require the
// cache lifetime to start at exactly the specified time.
func cachedForPeriod(t *testing.T, v *Verifier, key requestKey, start time.Time) *cachedResult {
	t.Helper()
	entry := v.cache.Get(key, newCacheValidityPeriod(start))
	last := start.Add(verificationTTL - time.Microsecond)
	if entry == nil || v.cache.Get(key, newCacheValidityPeriod(last)) != entry {
		t.Fatalf("expected a cached result from %v through %v", start, last)
	}
	return entry
}

func TestVerificationClock(t *testing.T) {
	runner := verifierRunner(t)
	roots, leaf := testCertificate(t, "proxy")
	peer := CreateFromDERCertChain([][]byte{leaf})
	valid := time.Unix(peer.ValidStart+1, 0)
	expired := time.Unix(peer.ValidExpiry+1, 0)

	for _, tc := range []struct {
		name            string
		worker, attempt time.Time
		ocsp            []byte
		samples         int
		want            error
	}{
		{"valid", valid, expired, nil, 4, nil},
		{"checked staple", valid, expired, []byte{1}, 4, nil},
		{"expired", expired, valid, nil, 4, base.ERR_CERT_DATE_INVALID},
		{"fallback staple", expired, valid, []byte{1}, 5, base.ERR_CERT_DATE_INVALID},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := NewVerifier(roots)
			if err != nil {
				t.Fatal(err)
			}

			// The cache lookup and miss have distinct timestamps. Only the
			// worker's first sample controls the validity of the chain.
			lookup := valid.Add(-time.Minute)
			start := valid.Add(1234567 * time.Nanosecond)
			samples := []time.Time{lookup, start, tc.worker, tc.attempt, valid}
			reads := 0
			now := func() time.Time {
				reads++
				if reads > len(samples) {
					return valid
				}
				return samples[reads-1]
			}
			verify := func() (bool, error) {
				done := make(chan error, 1)
				params := NewRequestParams(peer, "proxy.example", VerifyDisableNetworkFetches, tc.ocsp, nil)
				_, result := v.startVerification(runner, params, new(CertVerifyResult), func(err error) { done <- err }, now)
				if result == base.ERR_IO_PENDING {
					return false, <-done
				}
				return true, result
			}
			if hit, err := verify(); hit || err != tc.want || reads != tc.samples {
				t.Fatalf("cache hit %t, result %v, clock reads %d", hit, err, reads)
			}

			// Just before expiration the entry must still be valid, even
			// though the initial lookup was over a minute earlier.
			reads = 0
			now = func() time.Time {
				reads++
				return start.Truncate(time.Microsecond).Add(verificationTTL - time.Microsecond)
			}
			if hit, err := verify(); !hit || err != tc.want || reads != 1 {
				t.Fatalf("cache hit %t, result %v, clock reads %d", hit, err, reads)
			}
		})
	}
}

// Joining a job gives each request a separate cache lifetime. It never
// changes the clock or the validation already running on the worker.
func TestJoinedVerificationClock(t *testing.T) {
	runner := verifierRunner(t)
	roots, leaf := testCertificate(t, "proxy")
	v, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	peer := CreateFromDERCertChain([][]byte{leaf})
	expired := time.Unix(peer.ValidExpiry+1, 0)
	started, resume := make(chan struct{}), make(chan struct{})
	calls := 0
	now := func() time.Time {
		calls++
		if calls == 3 {
			close(started)
			<-resume
		}
		return time.Unix(peer.ValidStart+1, 0)
	}
	params := NewRequestParams(peer, "proxy.example", VerifyDisableNetworkFetches, nil, nil)
	first, err := v.startVerification(runner, params, new(CertVerifyResult),
		func(error) { t.Error("canceled request ran its callback") }, now)
	if err != base.ERR_IO_PENDING {
		close(resume)
		t.Fatal(err)
	}
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(resume)
		t.Fatal("worker did not sample the verification time")
	}

	done := make(chan error, 1)
	_, err = v.startVerification(runner, params, new(CertVerifyResult), func(err error) { done <- err }, fixedVerificationTime(expired))
	runner.Call(first.Cancel)
	close(resume)
	if err != base.ERR_IO_PENDING {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancellation interrupted the other request")
	}
	cachedForPeriod(t, v, params.key, expired)
}

func TestConcurrentVerificationCache(t *testing.T) {
	runner := verifierRunner(t)
	roots, leaf := testCertificate(t, "proxy")
	verifier, err := NewVerifier(roots)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC)
	ctx := context.Background()
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := verifier.VerifyCachedCertificate(ctx, runner, CreateFromDERCertChain([][]byte{leaf}), "proxy.example", nil, nil, now); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := verifier.cache.Size(); n != 1 {
		t.Fatal(n)
	}
	params := NewRequestParams(CreateFromDERCertChain([][]byte{leaf}), "proxy.example", VerifyDisableNetworkFetches, nil, nil)
	for _, at := range []time.Time{now.Add(-time.Second), now.Add(verificationTTL)} {
		if _, err := verifier.VerifyCachedCertificate(ctx, runner, CreateFromDERCertChain([][]byte{leaf}), "proxy.example", nil, nil, at); err != nil {
			t.Fatal(err)
		}
		cachedForPeriod(t, verifier, params.key, at)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := verifier.VerifyCachedCertificate(canceled, runner, CreateFromDERCertChain([][]byte{leaf}), "proxy.example", nil, nil, now); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := verifier.VerifyCachedCertificate(ctx, runner, CreateFromDERCertChain([][]byte{leaf}), "proxy.example", []byte{1}, nil, now); err != nil {
		t.Fatal(err)
	}
	if verifier.cache.Size() != 2 {
		t.Fatal("OCSP not in cache key")
	}
}
