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
)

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

const VerifyDisableNetworkFetches uint32 = 1 << 0

type RequestParams struct {
	certificate  *X509Certificate
	hostname     string
	flags        uint32
	ocspResponse []byte
	sctList      []byte
	key          requestKey
}

func NewRequestParams(certificate *X509Certificate, hostname string, flags uint32, ocspResponse, sctList []byte) RequestParams {
	params := RequestParams{
		certificate:  certificate,
		hostname:     hostname,
		flags:        flags,
		ocspResponse: bytes.Clone(ocspResponse),
		sctList:      bytes.Clone(sctList),
	}
	if certificate == nil {
		return params
	}
	ctx := sha256.New()
	for _, certHandle := range certificate.CertBuffers {
		sha256UpdateLengthPrefixed(ctx, certHandle)
	}
	sha256UpdateLengthPrefixed(ctx, []byte(hostname))
	var rawFlags [4]byte
	cacheByteOrder().PutUint32(rawFlags[:], params.flags)
	ctx.Write(rawFlags[:])
	sha256UpdateLengthPrefixed(ctx, params.ocspResponse)
	sha256UpdateLengthPrefixed(ctx, params.sctList)
	ctx.Sum(params.key[:0])
	return params
}

// RequestParams::operator< compares only the digest. Keep the comparable
// part as the key so cache and job lookups never compare certificate slices.
type requestKey [sha256.Size]byte

func (k requestKey) Less(other requestKey) bool {
	return bytes.Compare(k[:], other[:]) < 0
}

// The default verifier has one immutable verification procedure. We
// don't need Chromium's factory for replacing it after a config change.
func createDefaultWithoutCaching(roots []byte) (multiThreadedCertVerifier, error) {
	proc, err := createBuiltinWithChromeRootStore(roots)
	if err != nil {
		return multiThreadedCertVerifier{}, err
	}
	return multiThreadedCertVerifier{verifyProc: proc}, nil
}

// NewVerifier builds CertVerifier::CreateDefault's caching, coalescing
// and worker layers in that order.
func NewVerifier(roots []byte) (*Verifier, error) {
	underlying, err := createDefaultWithoutCaching(roots)
	if err != nil {
		return nil, err
	}
	return newCachingCertVerifier(coalescingCertVerifier{verifier: underlying}), nil
}
