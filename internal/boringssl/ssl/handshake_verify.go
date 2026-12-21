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
	ssl := h.ssl
	prevSession := ssl.established
	if prevSession != nil {
		if !peerCertificatesEqual(h.newSession, prevSession) {
			return ssl.sendFatal(SSL_AD_ILLEGAL_PARAMETER, SSL_R_SERVER_CERT_CHANGED)
		}
		h.newSession.ocsp = prevSession.ocsp
		h.newSession.scts = prevSession.scts
		h.newSession.verifyResult = prevSession.verifyResult
		return nil
	}

	alert := SSL_AD_CERTIFICATE_UNKNOWN
	var ret error
	if h.config.CustomVerifyCallback != nil {
		ret = h.config.CustomVerifyCallback(h.ctx, ssl, &alert)
	} else {
		ret = errors.New("TLS: missing certificate verifier")
	}
	switch ret {
	case nil:
		h.newSession.verifyResult = x509VOK
	case ErrWantCertificateVerify:
		// ssl_verify_retry leaves the session's verification result unset.
	default:
		h.newSession.verifyResult = x509VErrApplicationVerification
		return ssl.sendFatal(alert, errors.Join(ret, SSL_R_CERTIFICATE_VERIFY_FAILED))
	}
	return ret
}

func (h *handshake) reverifyPeerCert(sendAlert bool) error {
	alert := SSL_AD_CERTIFICATE_UNKNOWN
	var err error
	if h.config.CustomVerifyCallback != nil {
		err = h.config.CustomVerifyCallback(h.ctx, h.ssl, &alert)
	} else {
		err = errors.New("TLS: missing certificate verifier")
	}
	if err != nil && err != ErrWantCertificateVerify {
		err = errors.Join(err, SSL_R_CERTIFICATE_VERIFY_FAILED)
		if sendAlert {
			return h.ssl.sendFatal(alert, err)
		}
	}
	return err
}
