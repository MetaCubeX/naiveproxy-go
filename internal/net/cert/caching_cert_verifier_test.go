package cert

import (
	"context"
	"testing"
	"time"

	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

func TestVerificationClock(t *testing.T) {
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
				_, result := v.VerifyCachedCertificateAsync(context.Background(), peer, "proxy.example",
					tc.ocsp, nil, now, func(_ CertVerifyResult, err error) { done <- err })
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
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, err = v.VerifyCachedCertificateAsync(ctx, peer, "proxy.example", nil, nil, now,
		func(CertVerifyResult, error) { t.Error("canceled request ran its callback") })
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
	_, err = v.VerifyCachedCertificateAsync(context.Background(), peer, "proxy.example", nil, nil,
		fixedVerificationTime(expired), func(_ CertVerifyResult, err error) { done <- err })
	cancel()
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
	key := newRequestParams(peer, "proxy.example", nil, nil).key
	v.mu.Lock()
	defer v.mu.Unlock()
	if entry := v.cache.entries[key]; !entry.verificationTime.Equal(expired) {
		t.Fatalf("cache entry starts at %v, want %v", entry.verificationTime, expired)
	}
}
