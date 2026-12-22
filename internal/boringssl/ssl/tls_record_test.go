package ssl

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"testing"

	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/aead"
	bs "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/bytestring"
	"github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/digest"
)

func expectAlert(t *testing.T, err error, code byte) {
	t.Helper()
	var ae *AlertError
	if !errors.As(err, &ae) || ae.Remote || ae.Alert != code {
		t.Fatalf("got %v, want local TLS alert %d", err, code)
	}
}

func recordConn(t testing.TB, id uint16) *Conn {
	t.Helper()
	suite := GetCipherByValue(id)
	v := TLS12
	if suite.algorithmMKey == kGeneric {
		v = TLS13
	}
	mac, key, iv, err := (&Conn{ssl3State: ssl3State{version: v}}).getKeyBlockLengths(suite)
	if err != nil {
		t.Fatal(err)
	}
	newAEAD := func(direction aead.Direction) aeadContext {
		a, err := createAEAD(direction, v, suite, bytes.Repeat([]byte{3}, key), bytes.Repeat([]byte{5}, mac), bytes.Repeat([]byte{7}, iv))
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	c := &Conn{config: &Config{}, ssl3State: ssl3State{version: v, aeadReadCtx: newAEAD(aead.Open), aeadWriteCtx: newAEAD(aead.Seal), establishedSession: &Session{sslVersion: v, cipher: suite}}}
	if v == TLS13 {
		c.readTrafficSecret = bytes.Repeat([]byte{9}, digest.Size(suite.handshakeDigest()))
		c.writeTrafficSecret = bytes.Clone(c.readTrafficSecret)
	}
	c.SetConnectState()
	c.initialHandshakeComplete = true
	return c
}

func sealForTest(t *testing.T, c *Conn, typ byte, in []byte) []byte {
	t.Helper()
	b := make([]byte, len(in)+c.maxSealOverhead())
	n, err := c.sealRecord(b, typ, in)
	if err != nil {
		t.Fatal(err)
	}
	return b[:n]
}

func TestSealRecordBuffers(t *testing.T) {
	c := recordConn(t, 0x1301)
	out := bytes.Repeat([]byte{0x51}, 64)
	before := bytes.Clone(out)
	for _, in := range [][]byte{out[:1], out[1:10], out[62:]} {
		n, err := c.sealRecord(out, recordApplicationData, in)
		if n != 0 || err != SSL_R_OUTPUT_ALIASES_INPUT || c.writeSequence != 0 || !bytes.Equal(out, before) {
			t.Fatalf("overlap: n=%d, err=%v, seq=%d", n, err, c.writeSequence)
		}
	}
	if _, err := c.sealRecord(out[:48], recordApplicationData, out[48:]); err != nil {
		t.Fatal("adjacent buffers", err)
	}
}

func TestSealScatterBuffers(t *testing.T) {
	for _, id := range []uint16{0xc02f, 0x1301} {
		a := recordConn(t, id).aeadWriteCtx
		size, err := a.ciphertextLen(16, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := bytes.Repeat([]byte{0xab}, size)
		before := bytes.Clone(out)
		prefix := a.explicitNonceLen()
		for _, start := range []int{0, prefix + 1, size - 16} {
			if start == prefix {
				continue
			}
			err = a.sealScatter(out, recordApplicationData, TLS12, 0, make([]byte, 5), out[start:start+16], nil)
			if err != SSL_R_OUTPUT_ALIASES_INPUT || !bytes.Equal(out, before) {
				t.Fatalf("%04x: overlap at %d: %v", id, start, err)
			}
		}
		if err := a.sealScatter(out, recordApplicationData, TLS12, 0, make([]byte, 5), out[prefix:prefix+16], nil); err != nil {
			t.Fatalf("%04x: in-place seal: %v", id, err)
		}
	}
}

func TestRecordCipherSuites(t *testing.T) {
	for _, id := range clientCipherIDs(true, false) {
		suite := GetCipherByValue(id)
		t.Run(fmt.Sprintf("%04x", suite.ProtocolID()), func(t *testing.T) {
			c := recordConn(t, suite.ProtocolID())
			for _, length := range []int{0, 1, 11, 12, 15, 16, 31, 255, 1024, maxPlainLength - 1, maxPlainLength} {
				in := bytes.Repeat([]byte{0x4d}, length)
				b := sealForTest(t, c, recordApplicationData, in)
				if b[0] != recordApplicationData || binary.BigEndian.Uint16(b[1:]) != TLS12 || int(binary.BigEndian.Uint16(b[3:])) != len(b)-recordHeaderLength {
					t.Fatalf("bad record header %x", b[:5])
				}
				orig := bytes.Clone(b)
				for _, k := range []int{0, 1, 4, 5, len(b) - 1} {
					_, data, need, status, err := c.openRecord(new(byte), b[:k])
					want := len(b)
					if k < recordHeaderLength {
						want = recordHeaderLength
					}
					if err != nil || status != openRecordPartial || data != nil || need != want {
						t.Fatalf("partial record[%d]: need %d err %v", k, need, err)
					}
				}
				typ, data, n, status, err := c.openRecord(new(byte), b)
				if err != nil || status != openRecordSuccess || typ != recordApplicationData || n != len(b) || !bytes.Equal(in, data) {
					t.Fatalf("round trip (%d): type=%d len=%d err=%v", length, typ, len(data), err)
				}
				_, _, _, _, err = c.openRecord(new(byte), orig)
				expectAlert(t, err, SSL_AD_BAD_RECORD_MAC)
				if c.readSequence != c.writeSequence {
					t.Fatal("replaying a record changed read sequence")
				}
			}
			if _, err := c.doTLSWrite(recordApplicationData, make([]byte, maxPlainLength+1)); err == nil {
				t.Fatal("oversize record")
			}
			for _, off := range []int{0, 1, -1} {
				c := recordConn(t, suite.ProtocolID())
				b := sealForTest(t, c, recordHandshake, []byte{mtFinished, 0, 0, 0})
				i := recordHeaderLength + off
				if off < 0 {
					i = len(b) + off
				}
				b[i] ^= 1
				_, _, _, _, err := c.openRecord(new(byte), b)
				expectAlert(t, err, SSL_AD_BAD_RECORD_MAC)
			}
			_, _, _, _, err := c.openRecord(new(byte), []byte{23, 3, 3, 0, 0})
			expectAlert(t, err, SSL_AD_BAD_RECORD_MAC)
			_, _, _, _, err = c.openRecord(new(byte), []byte{23, 3, 1, 0, 0})
			expectAlert(t, err, SSL_AD_PROTOCOL_VERSION)
		})
	}
}

func TestRecordLengthsAndVersion(t *testing.T) {
	c := recordConn(t, 0x1301)
	plain := &Conn{}
	if plain.recordVersion() != TLS10 {
		t.Fatal("initial record version")
	}
	for _, major := range []byte{2, 3, 4} {
		_, _, _, _, err := plain.openRecord(new(byte), []byte{22, major, 0xff, 0, 0})
		if major != 3 {
			expectAlert(t, err, SSL_AD_PROTOCOL_VERSION)
		} else if err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []int{maxPlainLength + 1, maxEncryptedLength, maxEncryptedLength + 1, 65535} {
		b := append([]byte{22, 3, 3, byte(n >> 8), byte(n)}, make([]byte, n)...)
		_, _, _, _, err := plain.openRecord(new(byte), b)
		expectAlert(t, err, SSL_AD_RECORD_OVERFLOW)
	}
	c.writeSequence = math.MaxUint64
	_, err := c.sealRecord(make([]byte, 1+c.maxSealOverhead()), recordApplicationData, []byte("x"))
	if err != ERR_R_OVERFLOW {
		t.Fatalf("seal error = %v", err)
	}
	c.readSequence = math.MaxUint64
	_, _, _, _, err = c.openRecord(new(byte), []byte{23, 3, 3, 0, 0})
	expectAlert(t, err, SSL_AD_INTERNAL_ERROR)
}

func TestRecordTLS13PaddingAndOuterType(t *testing.T) {
	for _, tc := range []struct {
		outer byte
		body  []byte
		bad   byte
	}{
		{23, []byte{42, recordHandshake, 0, 0, 0}, 0},
		{23, nil, SSL_AD_DECRYPT_ERROR},
		{23, make([]byte, 8), SSL_AD_DECRYPT_ERROR},
		{22, []byte{recordHandshake}, SSL_AD_DECODE_ERROR},
		{23, make([]byte, maxPlainLength+2), SSL_AD_RECORD_OVERFLOW},
	} {
		c := recordConn(t, 0x1301)
		n, err := c.aeadWriteCtx.ciphertextLen(len(tc.body), 0)
		if err != nil {
			t.Fatal(err)
		}
		b := append([]byte{tc.outer, 3, 3, byte(n >> 8), byte(n)}, make([]byte, n)...)
		if err = c.aeadWriteCtx.sealScatter(b[5:], tc.outer, TLS12, 0, b[:5], tc.body, nil); err != nil {
			t.Fatal(err)
		}
		typ, body, _, _, err := c.openRecord(new(byte), b)
		if tc.bad != 0 {
			expectAlert(t, err, tc.bad)
			continue
		}
		if err != nil || typ != recordHandshake || !bytes.Equal(body, []byte{42}) {
			t.Fatalf("type=%d body=%x err=%v", typ, body, err)
		}
	}
}

func TestEmptyFragmentsAndCCS(t *testing.T) {
	for _, ccs := range []bool{false, true} {
		c := recordConn(t, 0x1301)
		if ccs {
			c.hs = &handshake{ssl: c}
		}
		for i := 0; i <= maxEmptyRecords; i++ {
			var b []byte
			if ccs {
				b = []byte{recordChangeCipherSpec, 3, 3, 0, 1, 1}
			} else {
				b = sealForTest(t, c, recordApplicationData, nil)
			}
			_, _, _, status, err := c.openRecord(new(byte), b)
			if i == maxEmptyRecords {
				expectAlert(t, err, SSL_AD_UNEXPECTED_MESSAGE)
				continue
			}
			if err != nil || (status == openRecordDiscard) != ccs {
				t.Fatalf("ccs=%t empty record %d: %v", ccs, i, err)
			}
		}
		if ccs && c.readSequence != 0 {
			t.Fatal("CCS changed read sequence")
		}
	}
	c := recordConn(t, 0x1301)
	_, _, _, _, err := c.openRecord(new(byte), []byte{recordChangeCipherSpec, 3, 3, 0, 1, 1})
	expectAlert(t, err, SSL_AD_BAD_RECORD_MAC)
	c.emptyRecordCount = maxEmptyRecords
	c.warningAlertCount = maxWarningAlerts
	b := sealForTest(t, c, recordApplicationData, []byte{1})
	if _, _, _, _, err = c.openRecord(new(byte), b); err != nil || c.emptyRecordCount != 0 || c.warningAlertCount != 0 {
		t.Fatalf("counters not reset: %v", err)
	}
}

func TestAlertHandling(t *testing.T) {
	for _, id := range []uint16{0xc02f, 0x1301} {
		c := recordConn(t, id)
		alert := func(v ...byte) (bool, error) {
			_, _, _, status, err := c.openRecord(new(byte), sealForTest(t, c, recordAlert, v))
			return status == openRecordDiscard, err
		}
		for i := 0; i < maxWarningAlerts; i++ {
			if skip, err := alert(alertWarning, SSL_AD_USER_CANCELLED); err != nil || !skip {
				t.Fatalf("warning %d: %v", i, err)
			}
		}
		_, err := alert(alertWarning, SSL_AD_USER_CANCELLED)
		expectAlert(t, err, SSL_AD_UNEXPECTED_MESSAGE)
		c.warningAlertCount = 0
		_, err = alert(alertWarning, SSL_AD_BAD_CERTIFICATE)
		if c.version == TLS13 {
			expectAlert(t, err, SSL_AD_DECODE_ERROR)
		} else if err != nil {
			t.Fatal(err)
		}
		_, err = alert(3, SSL_AD_CLOSE_NOTIFY)
		expectAlert(t, err, SSL_AD_ILLEGAL_PARAMETER)
		_, err = alert(alertFatal)
		expectAlert(t, err, SSL_AD_DECODE_ERROR)
		_, err = alert(alertFatal, SSL_AD_BAD_RECORD_MAC)
		var ae *AlertError
		if !errors.As(err, &ae) || !ae.Remote || ae.Alert != SSL_AD_BAD_RECORD_MAC {
			t.Fatalf("remote alert: %v", err)
		}
		if _, err = alert(alertWarning, SSL_AD_CLOSE_NOTIFY); err != io.EOF {
			t.Fatal(err)
		}
		if _, _, _, _, err = c.openRecord(new(byte), nil); err != io.EOF {
			t.Fatal("missing EOF after close_notify")
		}
	}
}

func messageForTest(typ byte, body ...byte) message {
	var data bs.CBS
	data.Init(body)
	return message{typ: typ, body: data}
}

func TestHandshakeRecordBoundaries(t *testing.T) {
	c := recordConn(t, 0x1301)
	c.hsBuf = []byte{mtNewSessionTicket, 0, 0, 2, 1}
	_, _, _, _, err := c.openRecord(new(byte), sealForTest(t, c, recordApplicationData, []byte{1}))
	expectAlert(t, err, SSL_AD_UNEXPECTED_MESSAGE)
	c.hsBuf = []byte{mtNewSessionTicket, 1, 144, 1}
	expectAlert(t, c.canAcceptHandshakeData(new(byte)), SSL_AD_ILLEGAL_PARAMETER)
	c.hsBuf = []byte{mtNewSessionTicket, 1, 144, 0}
	if err = c.canAcceptHandshakeData(new(byte)); err != nil {
		t.Fatal(err)
	}
	c.hsBuf = []byte{mtKeyUpdate, 0, 0, 1, 1, mtKeyUpdate}
	if _, ok := c.getMessage(); !ok {
		t.Fatal("missing KeyUpdate")
	}
	expectAlert(t, c.setReadState(EncryptionApplication, c.aeadReadCtx, nil), SSL_AD_UNEXPECTED_MESSAGE)
	c.nextMessage()
	if !bytes.Equal(c.hsBuf, []byte{mtKeyUpdate}) {
		t.Fatalf("discarded fragment %x", c.hsBuf)
	}
	c = recordConn(t, 0xc02f)
	expectAlert(t, c.doPostHandshake(messageForTest(mtHelloRequest)), SSL_AD_NO_RENEGOTIATION)
	expectAlert(t, c.doPostHandshake(messageForTest(mtHelloRequest, 1)), SSL_AD_DECODE_ERROR)
	c.hsBuf = []byte{mtHelloRequest, 0, 0, 1}
	expectAlert(t, c.canAcceptHandshakeData(new(byte)), SSL_AD_ILLEGAL_PARAMETER)
}

func TestKeyUpdateLimits(t *testing.T) {
	c := recordConn(t, 0x1301)
	for _, b := range [][]byte{nil, {0, 1}, {2}} {
		expectAlert(t, c.doPostHandshake(messageForTest(mtKeyUpdate, b...)), SSL_AD_DECODE_ERROR)
	}
	c = recordConn(t, 0x1301)
	read, write := bytes.Clone(c.readTrafficSecret), bytes.Clone(c.writeTrafficSecret)
	for i := 0; i < maxKeyUpdates; i++ {
		if err := c.doPostHandshake(messageForTest(mtKeyUpdate, 1)); err != nil {
			t.Fatalf("update %d: %v", i, err)
		}
		if !c.keyUpdatePending || bytes.Equal(read, c.readTrafficSecret) || bytes.Equal(write, c.writeTrafficSecret) != (i > 0) {
			t.Fatalf("update %d invalid key transition", i)
		}
		read, write = bytes.Clone(c.readTrafficSecret), bytes.Clone(c.writeTrafficSecret)
	}
	expectAlert(t, c.doPostHandshake(messageForTest(mtKeyUpdate, 0)), SSL_AD_UNEXPECTED_MESSAGE)
	expectAlert(t, c.doPostHandshake(messageForTest(mtHelloRequest)), SSL_AD_UNEXPECTED_MESSAGE)
	peer := recordConn(t, 0x1301)
	typ, b, n, status, err := peer.openRecord(new(byte), c.pendingFlight)
	if err != nil || status != openRecordSuccess || typ != recordHandshake || !bytes.Equal(b, []byte{mtKeyUpdate, 0, 0, 1, 0}) || n != len(c.pendingFlight) {
		t.Fatalf("invalid reply type=%d body=%x n=%d err=%v", typ, b, n, err)
	}
}

func TestHandshakeBufferLifetime(t *testing.T) {
	c := testClientConnection(&testOptions{}, nil, nil)
	c.version = TLS13
	first := handshakeMessage(mtCertificate, []byte{1, 2, 3})
	second := handshakeMessage(mtCertificateVerify, []byte{4})
	c.appendHandshakeData(first[:2])
	if _, ok := c.getMessage(); ok {
		t.Fatal("accepted a partial handshake header")
	}
	c.appendHandshakeData(first[2:])
	c.appendHandshakeData(second)
	base := &c.hsBuf[0]
	msg, ok := c.getMessage()
	if !ok || !bytes.Equal(msg.raw, first) || !c.hasUnprocessedHandshakeData() {
		t.Fatal("not tracking the next message")
	}
	if cap(msg.raw) != len(first) || cap(msg.body.Data()) != len(first)-4 {
		t.Fatal("message view extends into the following handshake")
	}
	c.nextMessage()
	if &c.hsBuf[0] != base || !bytes.Equal(c.hsBuf, second) || c.hasMessage {
		t.Fatal("next message was not moved to the beginning")
	}
	c.nextMessage()
	if c.hsBuf == nil || len(c.hsBuf) != 0 {
		t.Fatal("lost the handshake buffer between messages")
	}
	c.appendHandshakeData(second)
	if &c.hsBuf[0] != base {
		t.Fatal("failed to reuse the handshake buffer")
	}
	c.nextMessage()
	c.onHandshakeComplete()
	if c.hsBuf != nil {
		t.Fatal("retained handshake buffer")
	}
	c.hs = nil
	c.appendHandshakeData(handshakeMessage(mtKeyUpdate, []byte{0}))
	c.nextMessage()
	if c.hsBuf != nil {
		t.Fatal("retained post-handshake buffer")
	}
}

func TestHandshakeRequiresTranscript(t *testing.T) {
	c := testClientConnection(&testOptions{}, nil, nil)
	h := c.hs
	h.newSession = &Session{sslVersion: TLS12, cipher: GetCipherByValue(0xc02f)}
	if h.recordHandshakeHashesForChannelID() {
		t.Error("recorded a missing handshake digest")
	}
	if err := h.sendFinished(); err != ERR_R_INTERNAL_ERROR || c.previousClientFinished != nil ||
		len(c.pendingHSData) != 0 || len(c.pendingFlight) != 0 {
		t.Error("queued Finished without a handshake digest")
	}
	h.extendedMasterSecret = true
	if h.generateMasterSecret([]byte{1}) != nil {
		t.Error("derived an extended master secret without a handshake digest")
	}
	if h.deriveEarlySecret() || h.deriveHandshakeSecrets() ||
		h.deriveApplicationSecrets() || h.deriveResumptionSecret() || h.tls13FinishedMAC(true) != nil {
		t.Error("derived TLS 1.3 secrets without a handshake digest")
	}
	var input []byte
	if h.certVerifySignatureInput(&input) {
		t.Error("constructed CertificateVerify input without a handshake digest")
	}
}

func TestTLS13TrafficKeyOwnership(t *testing.T) {
	for _, id := range []uint16{0x1301, 0x1302, 0x1303} {
		for _, quic := range []bool{false, true} {
			c := recordConn(t, id)
			if quic {
				c.quicMethod = &quicTestCallbacks{}
			}
			secret := bytes.Repeat([]byte{0xa1}, digest.Size(c.establishedSession.digest()))
			for _, direction := range []aead.Direction{aead.Seal, aead.Open} {
				if err := c.setTrafficKey(EncryptionApplication, direction, c.establishedSession, secret); err != nil {
					t.Fatal(err)
				}
			}
			secret[0] = 0x01
			if c.readTrafficSecret[0] != 0xa1 || c.writeTrafficSecret[0] != 0xa1 || &c.readTrafficSecret[0] == &c.writeTrafficSecret[0] {
				t.Fatal("record state retained a borrowed traffic secret")
			}
		}
	}
}

func TestHandshakeErrorRestored(t *testing.T) {
	c := testClientConnection(&testOptions{Config: Config{MinVersion: TLS13, MaxVersion: TLS12}}, nil, nil)
	err := c.doHandshake()
	if err == nil || c.hs.wait != hsError {
		t.Fatalf("initial handshake: %v", err)
	}
	if retry := c.doHandshake(); retry != err {
		t.Fatalf("retry: got %v, want %v", retry, err)
	}
}

func TestSealScatterRejectsShortOutput(t *testing.T) {
	for _, a := range []aeadContext{{}, recordConn(t, 0xc02f).aeadWriteCtx, recordConn(t, 0x1301).aeadWriteCtx} {
		in := []byte("hello")
		size, err := a.ciphertextLen(len(in), 0)
		if err != nil {
			t.Fatal(err)
		}
		out := bytes.Repeat([]byte{0x54}, size-1)
		before := bytes.Clone(out)
		if err := a.sealScatter(out, 23, TLS12, 0, nil, in, nil); err == nil || !bytes.Equal(out, before) {
			t.Fatalf("short output: err=%v, out=%x", err, out)
		}
	}
}

func TestAlertDescStringLong(t *testing.T) {
	for code, want := range map[int]string{0: "close notify", 10: "unexpected_message", 21: "decryption failed", 48: "unknown CA", 90: "user canceled", 115: "unknown PSK identity", 121: "ECH required", 255: "unknown", 0x228: "handshake failure", -1: "unknown"} {
		if got := AlertDescStringLong(code); got != want {
			t.Fatalf("alert %d: got %q want %q", code, got, want)
		}
	}
}

func TestUnexpectedHandshakeMessage(t *testing.T) {
	for _, tc := range []struct {
		read func(*handshake) (hsWait, error)
		want byte
	}{
		{(*handshake).doReadServerHelloDone, mtServerHelloDone},
		{(*handshake).getFinished, mtFinished},
		{(*handshake).doReadEncryptedExtensions, mtEncryptedExtensions},
		{(*handshake).doReadServerCertificateTLS13, mtCertificate},
		{(*handshake).doReadServerFinishedTLS13, mtFinished},
	} {
		c := testClientConnection(&testOptions{}, nil, nil)
		c.hsBuf = []byte{mtServerHello, 0, 0, 0}
		wait, err := tc.read(c.hs)
		expectAlert(t, err, SSL_AD_UNEXPECTED_MESSAGE)
		if wait != hsError || !c.hasMessage || len(c.hsBuf) != 4 {
			t.Fatalf("expected type %d: unexpected message was consumed", tc.want)
		}
		want := fmt.Sprintf("UNEXPECTED_MESSAGE: got type %d, wanted type %d", mtServerHello, tc.want)
		if got := errors.Unwrap(err).Error(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	}
}

func TestSealRecordOutputBounds(t *testing.T) {
	// tls_seal_record checks the encoded length. The plaintext fragment
	// limit is enforced by the calling handshake and application writers.
	plain := &Conn{}
	in := make([]byte, 0xffff)
	out := make([]byte, recordHeaderLength+len(in))
	for _, size := range []int{maxPlainLength + 1, 0xfffe} {
		if n, err := plain.sealRecord(out, recordHandshake, in[:size]); n != recordHeaderLength+size || err != nil {
			t.Fatalf("plaintext length %d: %d, %v", size, n, err)
		}
	}
	if n, err := plain.sealRecord(out, recordHandshake, in); n != 0 || err != SSL_R_RECORD_TOO_LARGE || plain.writeSequence != 2 {
		t.Fatalf("oversize ciphertext: %d, %v, seq=%d", n, err, plain.writeSequence)
	}

	for _, id := range clientCipherIDs(true, false) {
		c := recordConn(t, id)
		in := []byte("sample")
		exact := len(sealForTest(t, c, recordHandshake, in))
		out := bytes.Repeat([]byte{0x64}, exact+1)
		original := bytes.Clone(out)
		seq := c.writeSequence
		if n, err := c.sealRecord(out[:exact-1], recordHandshake, in); n != 0 || err == nil || !bytes.Equal(out, original) || c.writeSequence != seq {
			t.Fatalf("%04x: short output was accepted or modified", id)
		}
		if n, err := c.sealRecord(out, recordHandshake, in); n != exact || err != nil || out[exact] != 0x64 || c.writeSequence != seq+1 {
			t.Fatalf("%04x: seal wrote %d, want %d, error %v", id, n, exact, err)
		}
	}
}

func TestTrafficKeyContextLifetime(t *testing.T) {
	for _, id := range []uint16{0x1301, 0x1302} {
		c := recordConn(t, id)
		msg := []byte("application data")
		priorRead, priorWrite := c.aeadReadCtx, c.aeadWriteCtx
		before := sealForTest(t, c, recordApplicationData, msg)
		for _, direction := range []aead.Direction{aead.Open, aead.Seal} {
			if err := c.rotateTrafficKey(direction); err != nil {
				t.Fatal(err)
			}
		}
		if c.readSequence != 0 || c.writeSequence != 0 {
			t.Fatal("new traffic key retained a sequence number")
		}
		// The detached flight still belongs to the old key. The old key must
		// also remember that it already sealed sequence number zero.
		header, body := before[:recordHeaderLength], before[recordHeaderLength:]
		prior, err := priorRead.open(recordApplicationData, TLS12, 0, header, body)
		if err != nil || !bytes.Equal(prior, append(bytes.Clone(msg), recordApplicationData)) {
			t.Fatalf("old read key changed during KeyUpdate: %v", err)
		}
		if err := priorWrite.sealScatter(body, recordApplicationData, TLS12, 0, header, msg, []byte{recordApplicationData}); err == nil || !bytes.Equal(body, make([]byte, len(body))) {
			t.Fatal("old write key lost nonce state or retained failed output")
		}
		after := sealForTest(t, c, recordApplicationData, msg)
		_, got, _, status, err := c.openRecord(new(byte), after)
		if err != nil || status != openRecordSuccess || !bytes.Equal(got, msg) {
			t.Fatalf("updated keys did not start at zero: %v", err)
		}
	}
}

func TestInvalidAEADKeyLengths(t *testing.T) {
	for _, id := range []uint16{0xc013, 0xc014, 0xc02f, 0xc030, 0xcca8} {
		suite := GetCipherByValue(id)
		a, macLen, ivLen := suite.getEVPAEAD(TLS12)
		keyLen := a.KeyLength() - macLen
		for _, lens := range [][3]int{{keyLen - 1, macLen, ivLen}, {keyLen + 1, macLen, ivLen}, {aead.MaxKeyLength + 1, macLen, ivLen}, {keyLen, macLen + 1, ivLen}, {keyLen, macLen, ivLen + 1}} {
			ctx, err := createAEAD(aead.Seal, TLS12, suite, make([]byte, lens[0]), make([]byte, lens[1]), make([]byte, lens[2]))
			if err == nil || !ctx.isNull() || ctx.aead != nil {
				t.Fatalf("suite %04x accepted lengths %v", id, lens)
			}
		}
	}
}

func TestRecordAlertOutput(t *testing.T) {
	// tls_open_record writes out_type only on success. It sets out_alert
	// only for errors, including the explicit zero for a peer fatal alert.
	for _, tc := range []struct {
		name       string
		record     []byte
		ret        openRecordResult
		typ, alert byte
		consumed   int
	}{
		{"partial", []byte{recordHandshake, 3}, openRecordPartial, 0, 0xff, 5},
		{"partial body", []byte{recordHandshake, 3, 3, 0, 4}, openRecordPartial, 0, 0xff, 9},
		{"handshake", []byte{recordHandshake, 3, 3, 0, 1, 0}, openRecordSuccess, recordHandshake, 0xff, 6},
		{"warning", []byte{recordAlert, 3, 3, 0, 2, alertWarning, SSL_AD_USER_CANCELLED}, openRecordDiscard, 0, 0xff, 7},
		{"close", []byte{recordAlert, 3, 3, 0, 2, alertWarning, SSL_AD_CLOSE_NOTIFY}, openRecordCloseNotify, 0, 0xff, 7},
		{"fatal", []byte{recordAlert, 3, 3, 0, 2, alertFatal, SSL_AD_HANDSHAKE_FAILURE}, openRecordError, 0, 0, 7},
		{"version", []byte{recordHandshake, 2, 0, 0, 0}, openRecordError, 0, SSL_AD_PROTOCOL_VERSION, 0},
		{"short alert", []byte{recordAlert, 3, 3, 0, 1, alertFatal}, openRecordError, 0, SSL_AD_DECODE_ERROR, 6},
	} {
		var c Conn
		alert := byte(0xff)
		typ, _, n, ret, err := c.openRecord(&alert, tc.record)
		if typ != tc.typ || n != tc.consumed || ret != tc.ret || alert != tc.alert {
			t.Fatalf("%s: type %d, consumed %d, status %d, alert %d, err %v", tc.name, typ, n, ret, alert, err)
		}
		if ret == openRecordError && alert != 0 {
			expectAlert(t, err, alert)
		}
	}
}

func TestRecordMethodAlerts(t *testing.T) {
	for _, tc := range []struct {
		name  string
		open  func(*Conn, *byte, []byte) (int, openRecordResult, error)
		input []byte
		alert byte
	}{
		{"handshake", (*Conn).sslOpenHandshake, []byte{recordApplicationData, 3, 3, 0, 1, 1}, SSL_AD_UNEXPECTED_MESSAGE},
		{"CCS type", (*Conn).sslOpenChangeCipherSpec, []byte{recordApplicationData, 3, 3, 0, 1, 1}, SSL_AD_UNEXPECTED_MESSAGE},
		{"CCS body", (*Conn).sslOpenChangeCipherSpec, []byte{recordChangeCipherSpec, 3, 3, 0, 1, 2}, SSL_AD_ILLEGAL_PARAMETER},
		{"app data", func(c *Conn, alert *byte, b []byte) (int, openRecordResult, error) {
			_, n, ret, err := c.sslOpenAppData(alert, b)
			return n, ret, err
		}, []byte{recordChangeCipherSpec, 3, 3, 0, 1, 1}, SSL_AD_UNEXPECTED_MESSAGE},
	} {
		var c Conn
		alert := SSL_AD_DECODE_ERROR
		if n, ret, err := tc.open(&c, &alert, tc.input[:1]); n != recordHeaderLength || ret != openRecordPartial || alert != SSL_AD_DECODE_ERROR || err != nil {
			t.Fatalf("%s: partial record needs %d, status %d, alert %d, err %v", tc.name, n, ret, alert, err)
		}
		n, ret, err := tc.open(&c, &alert, tc.input)
		if n != len(tc.input) || ret != openRecordError || alert != tc.alert {
			t.Fatalf("%s: consumed %d, status %d, alert %d, err %v", tc.name, n, ret, alert, err)
		}
		expectAlert(t, err, tc.alert)
		if n, ret, again := tc.open(&c, &alert, tc.input); n != 0 || ret != openRecordError || alert != 0 || again != err {
			t.Fatalf("%s: retry consumed %d, status %d, alert %d, err %v", tc.name, n, ret, alert, again)
		}
	}
}
