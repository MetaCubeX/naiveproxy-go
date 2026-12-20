// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/cert_issuer_source.h at ac39ea6853833c1f18fd23614091d11855e71752.

package pki

type IssuerRequest interface {
	GetNext(issuers *ParsedCertificateList)
}

type CertIssuerSource interface {
	SyncGetIssuersOf(cert *ParsedCertificate, issuers *ParsedCertificateList)
	AsyncGetIssuersOf(cert *ParsedCertificate, out *IssuerRequest)
}
