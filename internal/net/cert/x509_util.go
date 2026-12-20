// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/cert/x509_util.cc in NaiveProxy v154.0.8037.49-5.

package cert

import (
	"bytes"
	"sort"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/pkcs7"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/pki"
)

// CreateX509CertificateFromBuffers retains the TLS stack's immutable
// certificate buffers. Each slice reference takes the place of UpRef.
func CreateX509CertificateFromBuffers(buffers [][]byte) *X509Certificate {
	if len(buffers) == 0 {
		return nil
	}
	intermediateChain := make([][]byte, 0, len(buffers)-1)
	for i := 1; i < len(buffers); i++ {
		intermediateChain = append(intermediateChain, buffers[i])
	}
	return createFromBuffer(buffers[0], intermediateChain)
}

func createCertBuffersFromPKCS7Bytes(data []byte, handles *[][]byte) bool {
	var derData bs.CBS
	derData.Init(data)
	return pkcs7.GetRawCertificates(handles, &derData)
}

func defaultParseCertificateOptions() pki.ParseCertificateOptions {
	return pki.ParseCertificateOptions{AllowInvalidSerialNumbers: true}
}

func EncodeTLSRequestedTrustAnchorIDList(trustAnchorIDs [][]byte) []byte {
	trustAnchorIDs = append([][]byte(nil), trustAnchorIDs...)
	sort.Slice(trustAnchorIDs, func(i, j int) bool { return bytes.Compare(trustAnchorIDs[i], trustAnchorIDs[j]) < 0 })
	var result []byte
	for _, tai := range trustAnchorIDs {
		if len(tai) > 255 {
			panic("oversized trust anchor ID")
		}
		result = append(result, byte(len(tai)))
		result = append(result, tai...)
	}
	return result
}
