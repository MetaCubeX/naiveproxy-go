// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/cert_verifier.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"hash"
	"runtime"
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

// The trust store and verifier configuration are immutable for the lifetime
// of a client. mu serializes cache access and job completion on behalf of
// Chromium's verifier sequence.
type Verifier struct {
	store                *systemTrustStore
	additionalTrustStore pki.TrustStoreInMemory
	mu                   sync.Mutex
	cache                verificationCache
	joinableJobs         map[[32]byte]*verificationJob
}

func NewVerifier(roots []byte) (*Verifier, error) {
	store, err := createSSLSystemTrustStoreChromeRoot(roots)
	if err != nil {
		return nil, err
	}
	return &Verifier{store: store}, nil
}

// Chromium hashes the native representation of uint64_t lengths and the
// int verification flags. Go 1.20 has no binary.NativeEndian.
func cacheByteOrder() binary.ByteOrder {
	switch runtime.GOARCH {
	case "mips", "mips64", "ppc64", "s390x", "sparc64":
		return binary.BigEndian
	default:
		return binary.LittleEndian
	}
}

func sha256UpdateLengthPrefixed(ctx hash.Hash, s []byte) {
	var l [8]byte
	cacheByteOrder().PutUint64(l[:], uint64(len(s)))
	ctx.Write(l[:])
	ctx.Write(s)
}

const verifyDisableNetworkFetches uint32 = 1 << 0

type requestParams struct {
	certificate  *X509Certificate
	hostname     string
	flags        uint32
	ocspResponse []byte
	sctList      []byte
	key          [sha256.Size]byte
}

func newRequestParams(certificate *X509Certificate, hostname string, ocspResponse, sctList []byte) requestParams {
	params := requestParams{
		certificate:  certificate,
		hostname:     hostname,
		flags:        verifyDisableNetworkFetches,
		ocspResponse: bytes.Clone(ocspResponse),
		sctList:      bytes.Clone(sctList),
	}
	ctx := sha256.New()
	for _, certHandle := range certificate.CertBuffers {
		sha256UpdateLengthPrefixed(ctx, certHandle)
	}
	sha256UpdateLengthPrefixed(ctx, []byte(hostname))
	var flags [4]byte
	cacheByteOrder().PutUint32(flags[:], params.flags)
	ctx.Write(flags[:])
	sha256UpdateLengthPrefixed(ctx, params.ocspResponse)
	sha256UpdateLengthPrefixed(ctx, params.sctList)
	ctx.Sum(params.key[:0])
	return params
}
