// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/tls_record.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"encoding/binary"
	"io"
	"math"

	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/mem"
)

const (
	maxEmptyRecords  = 32
	maxWarningAlerts = 4
)

func (c *Conn) recordVersion() uint16 {
	if c.version == 0 {
		return TLS10
	}
	if c.version >= TLS13 {
		return TLS12
	}
	return c.version
}

// ssl_open_record_t from ssl/internal.h. A partial record reports the
// total size needed. All other results report the bytes consumed.
type openRecordResult uint8

const (
	openRecordSuccess openRecordResult = iota
	openRecordDiscard
	openRecordPartial
	openRecordCloseNotify
	openRecordError
)

func (c *Conn) openRecord(outAlert *byte, in []byte) (outType byte, out []byte, consumed int, ret openRecordResult, err error) {
	ret = openRecordError
	if c.readShutdown == shutdownCloseNotify {
		return 0, nil, 0, openRecordCloseNotify, io.EOF
	}
	if err = c.canAcceptHandshakeData(outAlert); err != nil {
		return
	}

	var cbs bs.CBS
	cbs.Init(in)
	var typ byte
	var version, ciphertextLen uint16
	if !cbs.GetU8(&typ) || !cbs.GetU16(&version) || !cbs.GetU16(&ciphertextLen) {
		return 0, nil, recordHeaderLength, openRecordPartial, nil
	}

	var versionOK bool
	if c.aeadReadCtx.isNull() {
		versionOK = version>>8 == 3
	} else {
		versionOK = version == c.recordVersion()
	}

	if !versionOK {
		*outAlert = SSL_AD_PROTOCOL_VERSION
		err = fail(*outAlert, SSL_R_WRONG_VERSION_NUMBER)
		return
	}
	if ciphertextLen > maxEncryptedLength {
		*outAlert = SSL_AD_RECORD_OVERFLOW
		err = fail(*outAlert, SSL_R_ENCRYPTED_LENGTH_TOO_LONG)
		return
	}
	var body bs.CBS
	if !cbs.GetBytes(&body, int(ciphertextLen)) {
		return 0, nil, recordHeaderLength + int(ciphertextLen), openRecordPartial, nil
	}
	header := in[:recordHeaderLength]
	consumed = len(in) - cbs.Len()

	if c.hasFinalVersion() && c.version >= TLS13 && c.InInit() &&
		typ == recordChangeCipherSpec && body.Len() == 1 && body.Data()[0] == 1 {
		c.emptyRecordCount++
		if c.emptyRecordCount > maxEmptyRecords {
			*outAlert = SSL_AD_UNEXPECTED_MESSAGE
			err = fail(*outAlert, SSL_R_TOO_MANY_EMPTY_FRAGMENTS)
			return
		}
		ret = openRecordDiscard
		return
	}
	if c.readSequence == math.MaxUint64 {
		*outAlert = SSL_AD_INTERNAL_ERROR
		err = fail(*outAlert, ERR_R_OVERFLOW)
		return
	}
	out, err = c.aeadReadCtx.open(typ, version, c.readSequence, header, body.Data())
	if err != nil {
		*outAlert = SSL_AD_BAD_RECORD_MAC
		err = fail(*outAlert, SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC)
		return
	}
	c.readSequence++
	hasPadding := !c.aeadReadCtx.isNull() && c.version >= TLS13
	limit := maxPlainLength
	if hasPadding {
		limit++
	}
	if len(out) > limit {
		*outAlert = SSL_AD_RECORD_OVERFLOW
		err = fail(*outAlert, SSL_R_DATA_LENGTH_TOO_LONG)
		return
	}
	if hasPadding {
		if typ != recordApplicationData {
			*outAlert = SSL_AD_DECODE_ERROR
			err = fail(*outAlert, SSL_R_INVALID_OUTER_RECORD_TYPE)
			return
		}
		for {
			if len(out) == 0 {
				*outAlert = SSL_AD_DECRYPT_ERROR
				err = fail(*outAlert, SSL_R_DECRYPTION_FAILED_OR_BAD_RECORD_MAC)
				return
			}
			typ = out[len(out)-1]
			out = out[:len(out)-1]
			if typ != 0 {
				break
			}
		}
	}
	if len(out) == 0 {
		c.emptyRecordCount++
		if c.emptyRecordCount > maxEmptyRecords {
			*outAlert = SSL_AD_UNEXPECTED_MESSAGE
			err = fail(*outAlert, SSL_R_TOO_MANY_EMPTY_FRAGMENTS)
			return
		}
	}
	if typ == recordAlert {
		ret, err = c.processAlert(outAlert, out)
		return
	}
	if typ != recordHandshake && c.hasUnprocessedHandshakeData() {
		*outAlert = SSL_AD_UNEXPECTED_MESSAGE
		err = fail(*outAlert, SSL_R_UNEXPECTED_RECORD)
		return
	}
	if len(out) > 0 {
		c.emptyRecordCount = 0
		c.warningAlertCount = 0
	}
	outType = typ
	ret = openRecordSuccess
	return
}

func (c *Conn) doSealRecord(out []byte, typ byte, in []byte) error {
	var extra []byte
	if !c.aeadWriteCtx.isNull() && c.version >= TLS13 {
		extra = []byte{typ}
	}
	ciphertextLen, err := c.aeadWriteCtx.ciphertextLen(len(in), len(extra))
	if err != nil {
		return SSL_R_RECORD_TOO_LARGE
	}
	if len(out) != recordHeaderLength+ciphertextLen {
		return internalError("incorrect TLS record length")
	}
	header := out[:recordHeaderLength]
	if len(extra) != 0 {
		header[0] = recordApplicationData
	} else {
		header[0] = typ
	}
	version := c.recordVersion()
	binary.BigEndian.PutUint16(header[1:], version)
	binary.BigEndian.PutUint16(header[3:], uint16(ciphertextLen))
	if c.writeSequence == math.MaxUint64 {
		return ERR_R_OVERFLOW
	}
	if err := c.aeadWriteCtx.sealScatter(out[recordHeaderLength:], header[0], version, c.writeSequence, header, in, extra); err != nil {
		return err
	}
	c.writeSequence++
	return nil
}

// Record splitting is only possible before TLS 1.1. The client's TLS
// versions always write a single header and explicit nonce.
func (c *Conn) sealScatterPrefixLen() int {
	return recordHeaderLength + c.aeadWriteCtx.explicitNonceLen()
}

func (c *Conn) sealScatterSuffixLen(inLen int) (int, bool) {
	extraInLen := 0
	if !c.aeadWriteCtx.isNull() && c.version >= TLS13 {
		extraInLen = 1
	}
	return c.aeadWriteCtx.suffixLen(inLen, extraInLen)
}

// tls_seal_record requires disjoint input and output. The handshake and
// application writers split plaintext into fragments before calling it.
func (c *Conn) sealRecord(out []byte, typ byte, in []byte) (int, error) {
	if mem.BuffersAlias(in, out) {
		return 0, SSL_R_OUTPUT_ALIASES_INPUT
	}
	prefixLen := c.sealScatterPrefixLen()
	suffixLen, ok := c.sealScatterSuffixLen(len(in))
	if !ok {
		return 0, ERR_R_OVERFLOW
	}
	n := prefixLen + len(in) + suffixLen
	if len(in)+prefixLen < len(in) || n < len(in)+prefixLen {
		return 0, SSL_R_RECORD_TOO_LARGE
	}
	if len(out) < n {
		return 0, SSL_R_BUFFER_TOO_SMALL
	}
	if err := c.doSealRecord(out[:n:n], typ, in); err != nil {
		return 0, err
	}
	return n, nil
}

func (c *Conn) processAlert(outAlert *byte, in []byte) (openRecordResult, error) {
	if len(in) != 2 {
		*outAlert = SSL_AD_DECODE_ERROR
		return openRecordError, fail(*outAlert, SSL_R_BAD_ALERT)
	}
	alertLevel, alertDescr := in[0], in[1]
	if alertLevel == alertWarning {
		if alertDescr == SSL_AD_CLOSE_NOTIFY {
			c.readShutdown = shutdownCloseNotify
			return openRecordCloseNotify, io.EOF
		}
		if c.hasFinalVersion() && c.version >= TLS13 && alertDescr != SSL_AD_USER_CANCELLED {
			*outAlert = SSL_AD_DECODE_ERROR
			return openRecordError, fail(*outAlert, SSL_R_BAD_ALERT)
		}
		c.warningAlertCount++
		if c.warningAlertCount > maxWarningAlerts {
			*outAlert = SSL_AD_UNEXPECTED_MESSAGE
			return openRecordError, fail(*outAlert, SSL_R_TOO_MANY_WARNING_ALERTS)
		}
		return openRecordDiscard, nil
	}
	if alertLevel == alertFatal {
		*outAlert = 0
		return openRecordError, &AlertError{Alert: alertDescr, Remote: true, Err: Reason(SSL_AD_REASON_OFFSET + int(alertDescr))}
	}
	*outAlert = SSL_AD_ILLEGAL_PARAMETER
	return openRecordError, fail(*outAlert, SSL_R_UNKNOWN_ALERT_TYPE)
}

// SSL_max_seal_overhead. TLS 1.2 and later never split CBC records.
func (c *Conn) maxSealOverhead() int {
	ret := recordHeaderLength
	ret += c.aeadWriteCtx.maxOverhead()
	if !c.aeadWriteCtx.isNull() && c.version >= TLS13 {
		ret++
	}
	return ret
}
