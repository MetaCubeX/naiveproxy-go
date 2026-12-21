// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/handshake_client.cc in NaiveProxy v154.0.8037.49-5.

package ssl

func (h *handshake) doTLS13() (hsWait, error) {
	wait, err := h.tls13ClientHandshake()
	if wait == hsOK {
		h.state = stateFinishClientHandshake
	}
	return wait, err
}

func (h *handshake) doFinishClientHandshake() (hsWait, error) {
	c := h.ssl
	if c.echStatus == echRejected {
		h.echAuthenticatedReject = true
		return hsError, c.sendFatal(SSL_AD_ECH_REQUIRED, SSL_R_ECH_REJECTED)
	}
	c.onHandshakeComplete()
	hasNewSession := h.newSession != nil
	if hasNewSession {
		c.established = h.newSession.duplicate(sessionDupAll)
		if !c.initialHandshakeComplete {
			c.established.notResumable = false
		}
		h.newSession = nil
	} else {
		c.established = c.session
	}
	h.handshakeFinalized = true
	c.initialHandshakeComplete = true
	if hasNewSession {
		c.updateCache()
	}
	h.state = stateDone
	return hsOK, nil
}

func (h *handshake) clientHandshake() (hsWait, error) {
	for h.state != stateDone {
		var wait hsWait
		var err error
		switch h.state {
		case stateStartConnect:
			wait, err = h.doStartConnect()
		case stateEnterEarlyData:
			wait, err = h.doEnterEarlyData()
		case stateEarlyReverifyServerCertificate:
			wait, err = h.doEarlyReverifyServerCertificate()
		case stateReadServerHello:
			wait, err = h.doReadServerHello()
		case stateTLS13:
			wait, err = h.doTLS13()
		case stateReadServerCertificate:
			wait, err = h.doReadServerCertificate()
		case stateReadCertificateStatus:
			wait, err = h.doReadCertificateStatus()
		case stateVerifyServerCertificate:
			wait, err = h.doVerifyServerCertificate()
		case stateReverifyServerCertificate:
			wait, err = h.doReverifyServerCertificate()
		case stateReadServerKeyExchange:
			wait, err = h.doReadServerKeyExchange()
		case stateReadCertificateRequest:
			wait, err = h.doReadCertificateRequest()
		case stateReadServerHelloDone:
			wait, err = h.doReadServerHelloDone()
		case stateSendClientCertificate:
			wait, err = h.doSendClientCertificate()
		case stateSendClientKeyExchange:
			wait, err = h.doSendClientKeyExchange()
		case stateSendClientCertificateVerify:
			wait, err = h.doSendClientCertificateVerify()
		case stateSendClientFinished:
			wait, err = h.doSendClientFinished()
		case stateFinishFlight:
			wait, err = h.doFinishFlight()
		case stateReadSessionTicket:
			wait, err = h.doReadSessionTicket()
		case stateProcessChangeCipherSpec:
			wait, err = h.doProcessChangeCipherSpec()
		case stateReadServerFinished:
			wait, err = h.doReadServerFinished()
		case stateFinishClientHandshake:
			wait, err = h.doFinishClientHandshake()
		default:
			return hsError, internalError("invalid handshake state")
		}
		if wait != hsOK {
			return wait, err
		}
	}
	return hsOK, nil
}
