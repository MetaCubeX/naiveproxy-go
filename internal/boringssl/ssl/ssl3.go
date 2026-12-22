// Copyright The BoringSSL Authors
// Copyright 1995-2016 The OpenSSL Project Authors. All Rights Reserved.
// Copyright (c) 2002, Oracle and/or its affiliates. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of include/openssl/ssl3.h in NaiveProxy v154.0.8037.49-5.

package ssl

const (
	masterSecretSize = 48
	ssl3RandomSize   = 32
	sessionIDSize    = 32

	recordHeaderLength    = 5
	handshakeHeaderLength = 4
	ssl3AlignPayload      = 8
	maxMDSize             = 64
	maxPlainLength        = 16384
	maxEncryptedOverhead  = 256 + maxMDSize
	maxEncryptedLength    = maxPlainLength + maxEncryptedOverhead
	maxPacketSize         = recordHeaderLength + maxEncryptedLength
)

const (
	recordChangeCipherSpec byte = 20
	recordAlert            byte = 21
	recordHandshake        byte = 22
	recordApplicationData  byte = 23
	alertWarning           byte = 1
	alertFatal             byte = 2
)

const (
	mtHelloRequest          byte = 0
	mtClientHello           byte = 1
	mtServerHello           byte = 2
	mtNewSessionTicket      byte = 4
	mtEndOfEarlyData        byte = 5
	mtEncryptedExtensions   byte = 8
	mtCertificate           byte = 11
	mtServerKeyExchange     byte = 12
	mtCertificateRequest    byte = 13
	mtServerHelloDone       byte = 14
	mtCertificateVerify     byte = 15
	mtClientKeyExchange     byte = 16
	mtFinished              byte = 20
	mtCertificateStatus     byte = 22
	mtKeyUpdate             byte = 24
	mtCompressedCertificate byte = 25
	mtMessageHash           byte = 254
)
