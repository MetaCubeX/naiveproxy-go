// Copyright 2000-2016 The OpenSSL Project Authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL crypto/evp/internal.h at ac39ea6853833c1f18fd23614091d11855e71752.

package evp

import (
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/fipsmodule/mldsa"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/rsa"
)

// EVP_PKEY_* identifiers from include/openssl/evp.h.
type KeyID int

const (
	KeyRSA     KeyID = 6
	KeyEC      KeyID = 408
	KeyEd25519 KeyID = 949
	KeyMLDSA44 KeyID = 967
	KeyMLDSA65 KeyID = 968
	KeyMLDSA87 KeyID = 969
)

// The SPKI decoder selects an ASN.1 method and, for EC, a named group.
// A verification context takes its operation method from the decoded key.
type PKeyAlgorithm struct {
	method *pkeyASN1Method
	group  *ec.Group
}

type decodeResult int

const (
	decodeError decodeResult = iota
	decodeOK
	decodeUnsupported
)

type pkeyASN1Method struct {
	id         KeyID
	oid        string
	pkeyMethod *pkeyMethod
	pubDecode  func(*PKeyAlgorithm, *PKey, *bs.CBS, *bs.CBS) decodeResult
	pubEncode  func(*bs.CBB, *PKey) bool
	pkeySize   func(*PKey) int
	pkeyBits   func(*PKey) int
	mlDSA      mlDSATraits
}

// pkeyData represents the single type-specific pointer in EvpPkey.
// set0 replaces the entire value when installing a key.
type pkeyData struct {
	RSA     *rsa.PublicKey
	EC      *ec.PublicKey
	Ed25519 *[32]byte
	MLDSA   *mldsa.PublicKey
}

type PKey struct {
	pkeyData
	ameth *pkeyASN1Method
}

type pkeyOperation int

const (
	opUndefined     pkeyOperation = 0
	opSign          pkeyOperation = 1 << 3
	opVerify        pkeyOperation = 1 << 4
	opVerifyRecover pkeyOperation = 1 << 5
	opEncrypt       pkeyOperation = 1 << 6
	opDecrypt       pkeyOperation = 1 << 7
	opTypeSig                     = opSign | opVerify | opVerifyRecover
	opTypeCrypt                   = opEncrypt | opDecrypt
)

// The only pointer-valued control parameter in the verifier is a digest.
type pkeyControl int

const (
	ctrlMD            pkeyControl = 1
	ctrlRSAPadding    pkeyControl = 0x1000 + 1
	ctrlRSAPSSSaltLen pkeyControl = 0x1000 + 3
)

type PKeyContext struct {
	pmeth     *pkeyMethod
	pkey      *PKey
	operation pkeyOperation

	// EvpPkeyCtx::data has one fixed type for the lifetime of the context.
	// Keep the two verifier states inline to avoid a separate allocation.
	rsa rsaPKeyContext
	ec  ecPKeyContext
}

// EVP_PKEY_CTX_METHOD entries used by the signature verifier.
type pkeyMethod struct {
	pkeyID        KeyID
	init          func(*PKeyContext) bool
	verify        func(*PKeyContext, []byte, []byte) bool
	verifyMessage func(*PKeyContext, []byte, []byte) bool
	ctrl          func(*PKeyContext, pkeyControl, int, *digest.MD) bool
}

// TLS peer SPKI algorithms. The PKI verifier passes its own narrower list.
func getDefaultEVPAlgorithms() []*PKeyAlgorithm {
	return []*PKeyAlgorithm{ECP256, ECP384, ECP521, Ed25519, RSA, MLDSA44, MLDSA65, MLDSA87}
}
