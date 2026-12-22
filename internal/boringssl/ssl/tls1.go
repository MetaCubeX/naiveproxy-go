// Copyright The BoringSSL Authors
// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// Copyright 2005 Nokia. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of include/openssl/tls1.h in NaiveProxy v154.0.8037.49-5.

package ssl

// TLSEXT_TYPE_* declarations. The wire order is set by the extensions table.
const (
	extServerName                    uint16 = 0
	extStatusRequest                 uint16 = 5
	extECPointFormats                uint16 = 11
	extSignatureAlgorithms           uint16 = 13
	extSRTP                          uint16 = 14
	extALPN                          uint16 = 16
	extClientCertType                uint16 = 19
	extServerCertType                uint16 = 20
	extPadding                       uint16 = 21
	extExtendedMasterSecret          uint16 = 23
	extQUICTransportParametersLegacy uint16 = 0xffa5
	extQUICTransportParameters       uint16 = 57
	extCertCompression               uint16 = 27
	extSessionTicket                 uint16 = 35
	extSupportedGroups               uint16 = 10
	extPreSharedKey                  uint16 = 41
	extEarlyData                     uint16 = 42
	extSupportedVersions             uint16 = 43
	extCookie                        uint16 = 44
	extPSKKeyExchangeModes           uint16 = 45
	extCertificateAuthorities        uint16 = 47
	extKeyShare                      uint16 = 51
	extRenegotiate                   uint16 = 0xff01
	extDelegatedCredential           uint16 = 34
	extALPSOld                       uint16 = 17513
	extALPS                          uint16 = 17613
	extECH                           uint16 = 0xfe0d
	extECHOuterExtensions            uint16 = 0xfd00
	extPAKE                          uint16 = 0x8a3b
	extSCT                           uint16 = 18
	extNextProtoNeg                  uint16 = 13172
	extChannelID                     uint16 = 30032
	extTrustAnchors                  uint16 = 0xca34
	extServerPadding                 uint16 = 4832
	extTLSFlags                      uint16 = 62
)

const CertCompressionBrotli uint16 = 2
