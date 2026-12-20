// Copyright 2014 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of third_party/boringssl/src/crypto/pkcs7/pkcs7.cc in NaiveProxy v154.0.8037.49-5.

// Package pkcs7 extracts certificates from PKCS #7 messages.
package pkcs7

import (
	"bytes"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
)

var signedDataOID = []byte{0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02}

const explicit0 = bs.ContextSpecific | bs.Constructed | 0

// parseHeader consumes one ASN.1 value, converting BER only as necessary.
// It leaves the cursor immediately after the SignedData content field.
func parseHeader(derBytes *[]byte, out, source *bs.CBS) bool {
	var in, contentInfo, contentType, wrappedSignedData, signedData bs.CBS
	var version uint64
	*derBytes = nil
	if !source.ASN1BERToDER(&in, derBytes) ||
		!in.GetASN1(&contentInfo, bs.Sequence) ||
		!contentInfo.GetASN1(&contentType, bs.Object) {
		goto err
	}
	if !contentType.MemEqual(signedDataOID) {
		goto err
	}
	if !contentInfo.GetASN1(&wrappedSignedData, explicit0) ||
		!wrappedSignedData.GetASN1(&signedData, bs.Sequence) ||
		!signedData.GetASN1Uint64(&version) ||
		!signedData.GetASN1(nil, bs.Set) ||
		!signedData.GetASN1(nil, bs.Sequence) {
		goto err
	}
	if version < 1 {
		goto err
	}
	out.Init(signedData.Data())
	return true

err:
	*derBytes = nil
	return false
}

// GetRawCertificates extracts the optional [0] set without interpreting any
// signer data. An invalid member rolls back the entire batch.
func GetRawCertificates(out *[][]byte, source *bs.CBS) bool {
	var signedData, certificates bs.CBS
	var derBytes []byte
	var ret, hasCertificates bool
	initialCertsLen := len(*out)
	if !parseHeader(&derBytes, &signedData, source) ||
		!signedData.GetOptionalASN1(&certificates, &hasCertificates, explicit0) {
		goto done
	}
	if !hasCertificates {
		certificates.Init(nil)
	}
	for certificates.Len() > 0 {
		var cert bs.CBS
		if !certificates.GetASN1Element(&cert, bs.Sequence) {
			goto done
		}
		*out = append(*out, bytes.Clone(cert.Data()))
	}
	ret = true

done:
	if !ret {
		for len(*out) != initialCertsLen {
			last := len(*out) - 1
			(*out)[last] = nil
			*out = (*out)[:last]
		}
	}
	return ret
}
