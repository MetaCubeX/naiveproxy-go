// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_cert.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/ec"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/evp"
)

const (
	keyUsageDigitalSignature = 0
	keyUsageEncipherment     = 2
)

func (h *handshake) parseCertChain(outAlert *byte, cbs *bs.CBS) error {
	h.newSession.certs = nil
	h.peerPubKey = nil

	var certificateList bs.CBS
	if !cbs.GetU24LengthPrefixed(&certificateList) {
		*outAlert = SSL_AD_DECODE_ERROR
		return fail(*outAlert, SSL_R_DECODE_ERROR)
	}
	if certificateList.Len() == 0 {
		return nil
	}

	var chain [][]byte
	var pubkey *evp.PKey
	for certificateList.Len() > 0 {
		var certificate bs.CBS
		if !certificateList.GetU24LengthPrefixed(&certificate) || certificate.Len() == 0 {
			*outAlert = SSL_AD_DECODE_ERROR
			return fail(*outAlert, SSL_R_CERT_LENGTH_MISMATCH)
		}
		if len(chain) == 0 {
			var err error
			pubkey, err = certParsePubkey(certificate)
			if err != nil {
				*outAlert = SSL_AD_DECODE_ERROR
				return fail(*outAlert, err)
			}
		}
		chain = append(chain, bytes.Clone(certificate.Data()))
	}

	h.newSession.certs = chain
	h.peerPubKey = pubkey
	return nil
}

func certSkipToSPKI(in bs.CBS, tbs *bs.CBS) bool {
	var top bs.CBS
	if !in.GetASN1(&top, bs.Sequence) ||
		in.Len() != 0 ||
		!top.GetASN1(tbs, bs.Sequence) ||
		!tbs.GetOptionalASN1(nil, nil, bs.Constructed|bs.ContextSpecific|0) ||
		!tbs.GetASN1(nil, bs.Integer) ||
		!tbs.GetASN1(nil, bs.Sequence) ||
		!tbs.GetASN1(nil, bs.Sequence) ||
		!tbs.GetASN1(nil, bs.Sequence) ||
		!tbs.GetASN1(nil, bs.Sequence) {
		return false
	}
	return true
}

func certParsePubkey(in bs.CBS) (*evp.PKey, error) {
	var tbs, spki bs.CBS
	if !certSkipToSPKI(in, &tbs) || !tbs.GetASN1Element(&spki, bs.Sequence) {
		return nil, SSL_R_CANNOT_PARSE_LEAF_CERT
	}
	key := parsePeerSubjectPublicKeyInfo(spki.Data())
	if key == nil {
		// EVP errors are not SSL_R_CANNOT_PARSE_LEAF_CERT.
		return nil, errors.New("invalid or unsupported peer public key")
	}
	return key, nil
}

func certCheckKeyUsage(in bs.CBS, bit uint32) error {
	var tbsCert, outerExtensions bs.CBS
	var hasExtensions bool
	if !certSkipToSPKI(in, &tbsCert) ||
		!tbsCert.GetASN1(nil, bs.Sequence) ||
		!tbsCert.GetOptionalASN1(nil, nil, bs.ContextSpecific|1) ||
		!tbsCert.GetOptionalASN1(nil, nil, bs.ContextSpecific|2) ||
		!tbsCert.GetOptionalASN1(&outerExtensions, &hasExtensions, bs.Constructed|bs.ContextSpecific|3) {
		return SSL_R_CANNOT_PARSE_LEAF_CERT
	}

	if !hasExtensions {
		return nil
	}

	var extensions bs.CBS
	if !outerExtensions.GetASN1(&extensions, bs.Sequence) {
		return SSL_R_CANNOT_PARSE_LEAF_CERT
	}

	for extensions.Len() > 0 {
		var extension, oid, contents bs.CBS
		if !extensions.GetASN1(&extension, bs.Sequence) ||
			!extension.GetASN1(&oid, bs.Object) ||
			(extension.PeekASN1Tag(bs.Boolean) && !extension.GetASN1(nil, bs.Boolean)) ||
			!extension.GetASN1(&contents, bs.OctetString) ||
			extension.Len() != 0 {
			return SSL_R_CANNOT_PARSE_LEAF_CERT
		}

		keyUsageOID := []byte{0x55, 0x1d, 0x0f}
		if oid.Len() != len(keyUsageOID) || !bytes.Equal(oid.Data(), keyUsageOID) {
			continue
		}

		var bitString bs.CBS
		if !contents.GetASN1(&bitString, bs.BitString) || contents.Len() != 0 {
			return SSL_R_CANNOT_PARSE_LEAF_CERT
		}
		if !bitString.IsValidASN1BitString() {
			return SSL_R_CANNOT_PARSE_LEAF_CERT
		}
		if !bitString.ASN1BitStringHasBit(bit) {
			return SSL_R_KEY_USAGE_BIT_INCORRECT
		}
		return nil
	}
	return nil
}

func parseCAList(outAlert *byte, in *bs.CBS) ([][]byte, error) {
	ret := make([][]byte, 0)
	var child bs.CBS
	if !in.GetU16LengthPrefixed(&child) {
		*outAlert = SSL_AD_DECODE_ERROR
		return nil, fail(*outAlert, SSL_R_LENGTH_MISMATCH)
	}
	for child.Len() > 0 {
		var distinguishedName bs.CBS
		if !child.GetU16LengthPrefixed(&distinguishedName) {
			*outAlert = SSL_AD_DECODE_ERROR
			return nil, fail(*outAlert, SSL_R_CA_DN_TOO_LONG)
		}
		ret = append(ret, bytes.Clone(distinguishedName.Data()))
	}
	// TLS_with_buffers_method installs ssl_noop_x509_method. CA names
	// remain opaque buffers and are not parsed by the X.509 verifier.
	return ret, nil
}

func (h *handshake) checkLeafCertificate() error {
	pkey := h.peerPubKey
	if h.newCipher.algorithmAuth&cipherAuthMaskForKey(pkey, true) == 0 {
		return SSL_R_WRONG_CERTIFICATE_TYPE
	}

	if pkey.ID() == evp.KeyEC {
		groupID, ok := nidToGroupID(pkey.GetECCurveNID())
		if !ok || !h.checkGroupID(groupID) ||
			pkey.GetECPointConvForm() != ec.PointConversionUncompressed {
			return SSL_R_BAD_ECC_CERT
		}
	}
	return nil
}

// Get0ServerRequestedCAs borrows the DER-encoded names for the duration
// of the handshake. Callers retaining a name must copy its bytes.
func (c *Conn) Get0ServerRequestedCAs() [][]byte {
	if c.hs == nil {
		return nil
	}
	return c.hs.caNames
}

// Get0PeerCertificates borrows the DER chain for the current handshake or session.
func (c *Conn) Get0PeerCertificates() [][]byte {
	session := c.GetSession()
	if session == nil {
		return nil
	}
	return session.certs
}
