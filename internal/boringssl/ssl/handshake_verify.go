// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"bytes"
	"errors"
)

func peerCertificatesEqual(a, b *Session) bool {
	if a.hasPeerCred() != b.hasPeerCred() {
		return false
	}
	if len(a.certs) != len(b.certs) {
		return false
	}
	for i, cert := range a.certs {
		if !bytes.Equal(cert, b.certs[i]) {
			return false
		}
	}
	return true
}

func (h *handshake) verifyPeerCert() error {
	if prev := h.ssl.established; prev != nil {
		if !peerCertificatesEqual(h.newSession, prev) {
			return h.ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SERVER_CERT_CHANGED)
		}
		h.newSession.ocsp = prev.ocsp
		h.newSession.scts = prev.scts
		h.newSession.verifyResult = prev.verifyResult
		return nil
	}
	err := h.verifyPeer(h.newSession)
	if err == ErrWantCertificateVerify {
		return err
	}
	if err != nil {
		h.newSession.verifyResult = x509VErrApplicationVerification
		return h.ssl.sendFatal(SSL_AD_CERTIFICATE_UNKNOWN, errors.Join(err, SSL_R_CERTIFICATE_VERIFY_FAILED))
	}
	h.newSession.verifyResult = x509VOK
	return nil
}

func (h *handshake) reverifyPeerCert(sendAlert bool) error {
	err := h.verifyPeer(h.session())
	if err != nil && err != ErrWantCertificateVerify {
		err = errors.Join(err, SSL_R_CERTIFICATE_VERIFY_FAILED)
		if sendAlert {
			return h.ssl.sendFatal(SSL_AD_CERTIFICATE_UNKNOWN, err)
		}
	}
	return err
}

func (h *handshake) verifyPeer(s *Session) error {
	if h.config.VerifyPeer == nil || s == nil || len(s.certs) == 0 {
		return errors.New("TLS: missing certificate verifier or peer certificates")
	}
	return h.config.VerifyPeer(h.ctx, s.certs, s.ocsp, s.scts)
}
