package ssl

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestSessionClockEdges(t *testing.T) {
	var session *Session
	if session.Time() != 0 {
		t.Fatal("nil session time")
	}
	// SSL_SESSION_get_time and SSL_SESSION_get_timeout preserve the
	// full unsigned ranges of the clock and timeout fields.
	session = &Session{time: ^uint64(0), timeout: ^uint32(0)}
	if session.Time() != session.time || session.Timeout() != session.timeout {
		t.Fatal("session time or timeout changed in the accessor")
	}
	c := testClientConnection(&testOptions{Now: func() time.Time { return time.Unix(-1, 999999999) }}, nil, nil)
	c.version = TLS13
	c.hs.getNewSession()
	if !c.ctx.getCurrentTime().Equal(time.Unix(0, 0)) || c.hs.newSession.Time() != 0 {
		t.Fatal("negative clock")
	}
	s := testPSK()
	now := s.time + 1<<32 + 1
	c.ctx.Now = func() time.Time { return time.Unix(int64(now), 0) }
	if s.timeValid(c) {
		t.Fatal("elapsed seconds truncated to uint32")
	}
	s.rebaseTime(c)
	if s.time != now || s.timeout != 0 || s.authTimeout != 0 {
		t.Fatal("session lifetime wrapped after rebasing")
	}
}

func TestSessionClockPrecision(t *testing.T) {
	c := testClientConnection(&testOptions{Now: func() time.Time { return time.Unix(123, 456789999) }}, nil, nil)
	if got := c.ctx.getCurrentTime(); got != time.Unix(123, 456789000) {
		t.Errorf("timeval callback returned %v", got)
	}
	c.ctx.Now = nil
	precision := time.Microsecond
	if runtime.GOOS == "windows" {
		precision = time.Millisecond
	}
	if got := c.ctx.getCurrentTime(); got != got.Truncate(precision) {
		t.Errorf("system clock returned %v", got)
	}
}

func TestSessionLifetime(t *testing.T) {
	now := int64(1000)
	c := testClientConnection(&testOptions{SessionTimeout: 400, Now: func() time.Time { return time.Unix(now, 0) }}, nil, nil)
	c.version = TLS12
	c.hs.getNewSession()
	s := c.hs.newSession
	if s.Time() != 1000 || s.Timeout() != 400 || s.authTimeout != 400 || s.ShouldBeSingleUse() || s.sessionType() != sessionNotResumable {
		t.Fatal("invalid TLS 1.2 session defaults")
	}
	for _, sec := range []int64{999, 1000, 1399, 1400} {
		now = sec
		if s.timeValid(c) != (sec >= 1000 && sec < 1400) {
			t.Fatalf("incorrect session time check at %d", sec)
		}
	}
	now = 1000
	s.notResumable = false
	s.sessionID = []byte{1}
	if s.sessionType() != sessionID {
		t.Fatal("missing session ID")
	}
	s.ticket = []byte{2}
	if s.sessionType() != sessionTicket {
		t.Fatal("ticket should override ID")
	}
	c.version = TLS13
	c.hs.getNewSession()
	s = c.hs.newSession
	if s.Timeout() != defaultSessionPSKDHETimeout || s.authTimeout != defaultSessionAuthTimeout || !s.ShouldBeSingleUse() {
		t.Fatal("invalid TLS 1.3 session defaults")
	}
	s.notResumable = false
	s.sessionID = []byte{1}
	if s.sessionType() != sessionNotResumable {
		t.Fatal("TLS 1.3 resumption without ticket")
	}
	s.ticket = []byte{2}
	if s.sessionType() != sessionPSK {
		t.Fatal("missing TLS 1.3 ticket")
	}
	now = 1111
	s.rebaseTime(c)
	if s.Timeout() != defaultSessionPSKDHETimeout-111 || s.authTimeout != defaultSessionAuthTimeout-111 {
		t.Fatal("ticket extended authentication lifetime")
	}
	s.renewTimeout(c, 1)
	if s.Timeout() != defaultSessionPSKDHETimeout-111 {
		t.Fatal("renewal must not shorten lifetime")
	}
	now = 1112
	s.renewTimeout(c, defaultSessionPSKDHETimeout)
	if s.Timeout() != defaultSessionPSKDHETimeout || s.authTimeout != defaultSessionAuthTimeout-112 {
		t.Fatal("renewal changed auth timeout")
	}
	now = 1114
	s.renewTimeout(c, defaultSessionAuthTimeout)
	if s.Timeout() != defaultSessionAuthTimeout-114 {
		t.Fatal("renewed beyond authentication lifetime")
	}
	now = 1000
	s.renewTimeout(c, defaultSessionAuthTimeout)
	if s.Timeout() != 0 || s.authTimeout != 0 || s.timeValid(c) {
		t.Fatal("retained session after clock rollback")
	}
}

func ticketForTest(timeout uint32, ticket []byte, exts ...[]byte) []byte {
	data := binary.BigEndian.AppendUint32(nil, timeout)
	data = binary.BigEndian.AppendUint32(data, 123)
	return joined(data, []byte{2, 1, 2}, prefixed16(ticket), prefixed16(exts...))
}

func testPSK() *Session {
	return &Session{sslVersion: TLS13, isQUIC: true, cipher: GetCipherByValue(0x1301), secret: bytes.Repeat([]byte{7}, 32), ticket: []byte{1, 2},
		ticketAgeAdd: 123, ticketAgeAddValid: true, time: 1000, timeout: 600, authTimeout: 700,
		certs: [][]byte{{1}}, ocspResponse: []byte{2}, signedCertTimestampList: []byte{3},
		ticketMaxEarlyData: 0xffffffff, earlyALPN: "h3", hasApplicationSettings: true, localApplicationSettings: []byte{0}, peerApplicationSettings: []byte{3, 4}}
}

func TestSessionDupFlags(t *testing.T) {
	for _, flags := range []sessionDupFlags{sessionDupAuthOnly, sessionIncludeNonAuth, sessionIncludeTicket, sessionDupAll} {
		s := testPSK()
		s.sessionID = []byte{4}
		s.groupID = 29
		s.originalHandshakeHash = []byte{5}
		s.peerSignatureAlgorithm = SignRSAPSSRSAESHA256
		s.ticketLifetimeHint = 300
		s.extendedMasterSecret = true
		s.isResumableAcrossNames = true
		s.verifyResult = x509VErrApplicationVerification
		n := s.duplicate(flags)
		if n == s || !n.notResumable || n.ticketAgeAddValid || n.isResumableAcrossNames {
			t.Fatalf("flags=%d copied resumption state", flags)
		}
		if n.sslVersion != s.sslVersion || !n.isQUIC || n.cipher != s.cipher || n.verifyResult != s.verifyResult ||
			n.peerSignatureAlgorithm != s.peerSignatureAlgorithm || n.time != s.time || n.timeout != s.timeout || n.authTimeout != s.authTimeout ||
			!bytes.Equal(n.secret, s.secret) || &n.secret[0] == &s.secret[0] || !peerCertificatesEqual(n, s) ||
			&n.certs[0] == &s.certs[0] || &n.certs[0][0] != &s.certs[0][0] || &n.ocspResponse[0] != &s.ocspResponse[0] || &n.signedCertTimestampList[0] != &s.signedCertTimestampList[0] {
			t.Fatalf("flags=%d authentication fields", flags)
		}
		if flags&sessionIncludeNonAuth != 0 {
			if !bytes.Equal(n.sessionID, s.sessionID) || &n.sessionID[0] == &s.sessionID[0] || n.groupID != s.groupID ||
				!bytes.Equal(n.originalHandshakeHash, s.originalHandshakeHash) || &n.originalHandshakeHash[0] == &s.originalHandshakeHash[0] ||
				n.ticketLifetimeHint != s.ticketLifetimeHint || n.ticketAgeAdd != s.ticketAgeAdd || n.ticketMaxEarlyData != s.ticketMaxEarlyData ||
				!n.extendedMasterSecret || !n.hasApplicationSettings || n.earlyALPN != s.earlyALPN ||
				!bytes.Equal(n.localApplicationSettings, s.localApplicationSettings) || &n.localApplicationSettings[0] == &s.localApplicationSettings[0] ||
				!bytes.Equal(n.peerApplicationSettings, s.peerApplicationSettings) || &n.peerApplicationSettings[0] == &s.peerApplicationSettings[0] {
				t.Fatalf("flags=%d non-authentication fields", flags)
			}
		} else if n.sessionID != nil || n.groupID != 0 || n.originalHandshakeHash != nil || n.ticketLifetimeHint != 0 || n.ticketAgeAdd != 0 || n.ticketMaxEarlyData != 0 ||
			n.extendedMasterSecret || n.hasApplicationSettings || n.earlyALPN != "" || n.localApplicationSettings != nil || n.peerApplicationSettings != nil {
			t.Fatalf("flags=%d copied unwanted non-authentication fields", flags)
		}
		if flags&sessionIncludeTicket != 0 {
			if !bytes.Equal(n.ticket, s.ticket) || &n.ticket[0] == &s.ticket[0] {
				t.Fatalf("flags=%d ticket ownership", flags)
			}
		} else if n.ticket != nil {
			t.Fatalf("flags=%d copied unwanted ticket", flags)
		}
	}
}

func TestSessionVerifyResult(t *testing.T) {
	h := extHandshake(TLS13)
	if h.newSession.verifyResult != x509VErrInvalidCall {
		t.Fatal("new session has a verification result")
	}
	h.newSession.certs = [][]byte{{1}}
	expectAlert(t, h.verifyPeerCert(), SSL_AD_CERTIFICATE_UNKNOWN)
	if h.newSession.verifyResult != x509VErrApplicationVerification {
		t.Fatal("failed verification not recorded")
	}
	h.config.CustomVerifyCallback = func(context.Context, *Conn, *byte) error { return nil }
	if err := h.verifyPeerCert(); err != nil || h.newSession.verifyResult != x509VOK {
		t.Fatalf("successful verification not recorded: %v", err)
	}
	h.config.CustomVerifyCallback = nil
	if h.reverifyPeerCert(false) == nil || h.newSession.verifyResult != x509VOK {
		t.Fatal("reverification modified a verified session")
	}
	h.ssl.establishedSession = h.newSession
	h.getNewSession()
	h.newSession.certs = [][]byte{{1}}
	if err := h.verifyPeerCert(); err != nil || h.newSession.verifyResult != x509VOK {
		t.Fatalf("lost verification result on renegotiation: %v", err)
	}
}

func TestSessionTicketAfterSheddingHandshakeConfig(t *testing.T) {
	var got *Session
	cfg := &testOptions{
		Now:                func() time.Time { return time.Unix(1010, 0) },
		NewSessionCallback: func(_ *Conn, s *Session) { got = s },
	}
	c := testClientConnection(cfg, nil, &quicTestCallbacks{})
	c.SetShedHandshakeConfig(true)
	initial := testPSK()
	c.SetSession(initial)
	c.establishedSession = testPSK()
	c.hs = nil
	c.maybeShedHandshakeConfig()
	cfg.Now, cfg.NewSessionCallback = nil, nil
	if c.config != nil || c.session != initial {
		t.Fatal("handshake config or original session had the wrong lifetime")
	}
	ticket := []byte{12, 34, 56}
	if err := c.processNewSessionTicket(messageForTest(mtNewSessionTicket, ticketForTest(90, ticket)...)); err != nil {
		t.Fatal(err)
	}
	if got == nil || got.Time() != 1010 || got.Timeout() != 90 || got.authTimeout != 690 || !bytes.Equal(got.ticket, ticket) {
		t.Fatal("post-handshake ticket lost the context clock or session callback")
	}
}

// Vectors from tls13_derive_session_psk in NaiveProxy v154.0.8037.49-5.
// The ticket nonce is a CBS_get_u8_length_prefixed field.
func TestDeriveSessionPSK(t *testing.T) {
	for _, tc := range []struct {
		id             uint16
		empty, longest string
	}{
		{0x1301, "1c03f488255c51422aa74d7bc0531e386825197580fa7889b6e3379e85944a6e", "f78212309746e0e8dabe5ebc93cd1386e906a5a2cd7e0cfeef31efed51be243b"},
		{0x1302, "6e1b8f2f4db8556a2e3221a427d2d83bc658985e1c7f23a2a3b26c40c7ce6d270b118ae5286c6e9d05cda0bfb884606b", "f074953330bd3a226cf4fdb89cd9e6a96897f03e9f8d4887b1a60586d6838f84e7bb208ff8c90006abca2e6a83427479"},
	} {
		s := testPSK()
		s.cipher = GetCipherByValue(tc.id)
		nonce := make([]byte, 256)
		for i := range nonce {
			nonce[i] = byte(i*3 + 5)
		}
		secret := bytes.Repeat([]byte{7}, len(tc.empty)/2)
		for _, v := range []struct {
			n    int
			want string
		}{{0, tc.empty}, {255, tc.longest}} {
			s.secret = bytes.Clone(secret)
			if !s.deriveSessionPSK(nonce[:v.n]) || hex.EncodeToString(s.secret) != v.want {
				t.Fatalf("suite=%04x nonce length=%d: wrong PSK", tc.id, v.n)
			}
		}
		s.secret = bytes.Clone(secret)
		if s.deriveSessionPSK(nonce) || !bytes.Equal(s.secret, secret) {
			t.Fatalf("suite=%04x: invalid context replaced the session secret", tc.id)
		}
	}
}

func TestNewSessionTicket(t *testing.T) {
	c := testClientConnection(&testOptions{Now: func() time.Time { return time.Unix(1010, 0) }}, nil, &quicTestCallbacks{})
	c.establishedSession = testPSK()
	c.establishedSession.notResumable = true
	c.establishedSession.ticketMaxEarlyData = 0
	ticket := []byte{12, 34, 56}
	early := extForTest(extEarlyData, []byte{255, 255, 255, 255})
	flags := extForTest(extTLSFlags, []byte{2, 0, 1})
	input := ticketForTest(90, ticket, early, flags, extForTest(0x9999))
	s, err := c.createSessionWithTicket(cbsForTest(input))
	if err != nil {
		t.Fatal(err)
	}
	for i := range input {
		input[i] = 0
	}
	tid := sha256.Sum256(ticket)
	if s.Time() != 1010 || s.Timeout() != 90 || s.authTimeout != 690 || !bytes.Equal(s.ticket, ticket) || !bytes.Equal(s.sessionID, tid[:]) ||
		!s.ticketAgeAddValid || s.ticketAgeAdd != 123 || s.ticketMaxEarlyData != 0xffffffff || !s.isResumableAcrossNames || s.sessionType() != sessionPSK ||
		bytes.Equal(s.secret, c.establishedSession.secret) || !peerCertificatesEqual(s, c.establishedSession) {
		t.Fatal("incorrect ticket derivation")
	}
	without := s.CopyWithoutEarlyData()
	if without == s || without.ticketMaxEarlyData != 0 || without.ticketAgeAddValid || without.isResumableAcrossNames ||
		without.CopyWithoutEarlyData() != without || without.sessionType() != sessionPSK || s.ticketMaxEarlyData == 0 ||
		!bytes.Equal(without.ticket, s.ticket) || !bytes.Equal(without.secret, s.secret) {
		t.Fatal("bad SSL_SESSION_copy_without_early_data")
	}
	for _, age := range []uint32{0, 1, 589, 590, 591, 0xffffffff} {
		s, err := c.createSessionWithTicket(cbsForTest(ticketForTest(age, ticket)))
		if err != nil {
			t.Fatal(err)
		}
		want := age
		if want > 590 {
			want = 590
		}
		if s.Timeout() != want || s.timeValid(c) != (want > 0) {
			t.Fatalf("age=%d got %d", age, s.Timeout())
		}
	}
	for _, tc := range []struct {
		name  string
		input []byte
		alert byte
	}{
		{"truncated", []byte{1, 2}, SSL_AD_DECODE_ERROR},
		{"empty-ticket", ticketForTest(8, nil), SSL_AD_DECODE_ERROR},
		{"duplicate", ticketForTest(8, ticket, early, early), SSL_AD_ILLEGAL_PARAMETER},
		{"bad-early-data", ticketForTest(8, ticket, extForTest(extEarlyData, []byte{1})), SSL_AD_DECODE_ERROR},
		{"wrong-quic-size", ticketForTest(8, ticket, extForTest(extEarlyData, []byte{0, 0, 0, 1})), SSL_AD_ILLEGAL_PARAMETER},
		{"malformed-flags", ticketForTest(8, ticket, extForTest(extTLSFlags, []byte{0})), SSL_AD_DECODE_ERROR},
		{"non-minimal-flags", ticketForTest(8, ticket, extForTest(extTLSFlags, []byte{2, 1, 0})), SSL_AD_ILLEGAL_PARAMETER},
		{"trailing-data", append(ticketForTest(8, ticket), 0), SSL_AD_DECODE_ERROR},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.createSessionWithTicket(cbsForTest(tc.input))
			expectAlert(t, err, tc.alert)
		})
	}
	c.writeShutdown = shutdownError
	if err := c.processNewSessionTicket(messageForTest(mtNewSessionTicket, 1)); err != nil {
		t.Fatalf("parsed ticket after close: %v", err)
	}
}

type quicTestCallbacks struct {
	gotRead, gotWrite []EncryptionLevel
	alerts            []byte
	flight            []byte
	flushed           []int
}

func (q *quicTestCallbacks) SetReadSecret(_ *Conn, level EncryptionLevel, _ *Cipher, _ []byte) bool {
	q.gotRead = append(q.gotRead, level)
	return true
}

func (q *quicTestCallbacks) SetWriteSecret(_ *Conn, level EncryptionLevel, _ *Cipher, _ []byte) bool {
	q.gotWrite = append(q.gotWrite, level)
	return true
}

func (q *quicTestCallbacks) AddHandshakeData(_ *Conn, level EncryptionLevel, b []byte) bool {
	q.flight = append(q.flight, b...)
	return true
}

func (q *quicTestCallbacks) FlushFlight(_ *Conn) bool {
	q.flushed = append(q.flushed, len(q.flight))
	return true
}

func (q *quicTestCallbacks) SendAlert(_ *Conn, level EncryptionLevel, code byte) bool {
	q.alerts = append(q.alerts, code)
	return true
}

type failingQUICCallbacks struct{ quicTestCallbacks }

func (*failingQUICCallbacks) SetReadSecret(*Conn, EncryptionLevel, *Cipher, []byte) bool {
	return false
}
func (*failingQUICCallbacks) SetWriteSecret(*Conn, EncryptionLevel, *Cipher, []byte) bool {
	return false
}
func (*failingQUICCallbacks) AddHandshakeData(*Conn, EncryptionLevel, []byte) bool { return false }
func (*failingQUICCallbacks) FlushFlight(_ *Conn) bool                             { return false }
func (*failingQUICCallbacks) SendAlert(*Conn, EncryptionLevel, byte) bool          { return false }

func TestQUICCallbackReasons(t *testing.T) {
	c := testClientConnection(&testOptions{}, nil, new(failingQUICCallbacks))
	ctx := aeadContext{cipher: GetCipherByValue(0x1301)}
	c.readSequence, c.writeSequence = 4, 7
	for _, err := range []error{c.setReadState(EncryptionHandshake, ctx, nil), c.setWriteState(EncryptionHandshake, ctx, nil)} {
		if err != errNoReason || err.Error() != "" {
			t.Fatalf("secret rejection added an error to the queue: %v", err)
		}
	}
	if c.quicReadLevel != EncryptionInitial || c.quicWriteLevel != EncryptionInitial || c.readSequence != 4 || c.writeSequence != 7 ||
		c.aeadReadCtx.cipher != nil || c.aeadWriteCtx.cipher != nil {
		t.Fatal("rejected keys changed the record state")
	}
	c.pendingHSData = []byte{1}
	for _, err := range []error{c.flushPendingHSData(), c.flush(), c.sendAlertImpl(alertFatal, SSL_AD_DECODE_ERROR)} {
		if err != SSL_R_QUIC_INTERNAL_ERROR {
			t.Fatalf("callback error: %v", err)
		}
	}
	if !c.alertDispatch || c.pendingHSData != nil {
		t.Fatal("wrong pending data after callback failures")
	}
	if err := c.flush(); err != SSL_R_PROTOCOL_IS_SHUTDOWN {
		t.Fatal(err)
	}
	if err := c.sendAlertImpl(alertFatal, SSL_AD_DECODE_ERROR); err != SSL_R_PROTOCOL_IS_SHUTDOWN {
		t.Fatal(err)
	}
	if _, err := c.tlsWriteAppData(new(bool), nil); err != SSL_R_PROTOCOL_IS_SHUTDOWN {
		t.Fatal(err)
	}
}

func earlyConfig() *testOptions {
	config := &testOptions{EnableEarlyData: true, ReverifyOnResume: true, Now: func() time.Time { return time.Unix(1100, 0) },
		Config: Config{CustomVerifyCallback: func(context.Context, *Conn, *byte) error { return nil }}}
	config.SetALPNProtos([]byte("\x02h3"))
	config.AddApplicationSettings("h3", []byte{0})
	return config
}

func TestQUICVerifyBeforeEarlyData(t *testing.T) {
	ctx := context.Background()
	rejected := errors.New("revoked")
	for _, tc := range []struct {
		name               string
		set                func(*testOptions, *Session)
		wantPSK, wantEarly bool
	}{
		{"valid", func(*testOptions, *Session) {}, true, true},
		{"disabled", func(c *testOptions, _ *Session) { c.EnableEarlyData = false }, true, false},
		{"expired", func(_ *testOptions, s *Session) { s.timeout = 100 }, false, false},
		{"rolled-back", func(_ *testOptions, s *Session) { s.time = 1200 }, false, false},
		{"tcp", func(_ *testOptions, s *Session) { s.isQUIC = false }, false, false},
		{"not-resumable", func(_ *testOptions, s *Session) { s.notResumable = true }, false, false},
		{"without-early-data", func(_ *testOptions, s *Session) { *s = *s.CopyWithoutEarlyData() }, true, false},
		{"different-protocol", func(_ *testOptions, s *Session) { s.earlyALPN = "h2" }, true, false},
		{"settings-absent", func(c *testOptions, _ *Session) { c.alpsConfigs = nil }, true, false},
		{"settings-changed", func(c *testOptions, _ *Session) { c.alpsConfigs[0].settings = []byte{1} }, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, session := earlyConfig(), testPSK()
			tc.set(cfg, session)
			rec := &quicTestCallbacks{}
			q := newTestQUICClient(cfg, []byte{1}, rec)
			q.SetSession(session)
			if err := q.Start(ctx); err != nil {
				t.Fatal(err)
			}
			defer q.Abort()
			if tc.wantPSK && q.session != session || !tc.wantPSK && q.session != nil {
				t.Fatal("invalid ownership of the supplied session")
			}
			if (len(q.hs.preSharedKeys) != 0) != tc.wantPSK || q.InEarlyData() != tc.wantEarly || (len(rec.gotWrite) != 0) != tc.wantEarly || len(rec.gotRead) != 0 {
				t.Fatalf("PSK=%v early=%v writes=%v", len(q.hs.preSharedKeys) != 0, q.InEarlyData(), rec.gotWrite)
			}
			if tc.wantEarly {
				if q.GetCurrentCipher().ProtocolID() != 0x1301 || q.NegotiatedProtocol() != "h3" || !bytes.Equal(q.PeerApplicationSettings(), []byte{3, 4}) || rec.gotWrite[0] != EncryptionEarlyData {
					t.Fatal("invalid early settings")
				}
				q.PeerApplicationSettings()[0] = 0
				if q.PeerApplicationSettings()[0] != 3 {
					t.Fatal("getter aliased cached state")
				}
			}
		})
	}
	cfg := earlyConfig()
	cfg.CustomVerifyCallback = func(context.Context, *Conn, *byte) error { return rejected }
	rec := &quicTestCallbacks{}
	q := newTestQUICClient(cfg, []byte{1}, rec)
	q.SetSession(testPSK())
	defer q.Abort()
	if err := q.Start(ctx); !errors.Is(err, rejected) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) || len(rec.gotWrite) != 0 || len(rec.alerts) != 0 || q.InEarlyData() {
		t.Fatalf("keys installed before verification: %v", err)
	}
	if err := q.HandleData(EncryptionInitial, nil); !errors.Is(err, rejected) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) {
		t.Fatal("lost verification error")
	}
}

func TestQUICHandshakeBoundaries(t *testing.T) {
	ctx := context.Background()
	cfg := earlyConfig()
	for _, q := range []*Conn{newTestQUICClient(nil, nil, nil), newTestQUICClient(cfg, nil, nil), newTestQUICClient(cfg, nil, &quicTestCallbacks{})} {
		if err := q.Start(ctx); err == nil {
			t.Fatal("started invalid QUIC client")
		}
		if q.InEarlyData() {
			t.Fatal("early state on invalid client")
		}
		q.Abort()
	}
	for _, tc := range []struct {
		level EncryptionLevel
		n     int
	}{
		{EncryptionHandshake, 1}, {EncryptionInitial, 16385}, {EncryptionApplication, 1},
	} {
		q := newTestQUICClient(cfg, []byte{1}, &quicTestCallbacks{})
		if err := q.HandleData(EncryptionInitial, nil); err == nil {
			t.Fatal("accepted data before Start")
		}
		if err := q.Start(ctx); err != nil {
			t.Fatal(err)
		}
		if err := q.Start(ctx); err == nil {
			t.Fatal("duplicate Start")
		}
		if err := q.HandleData(tc.level, make([]byte, tc.n)); err == nil || q.HandleData(EncryptionInitial, nil) != err {
			t.Fatalf("level %v n=%d err=%v", tc.level, tc.n, err)
		}
		q.Abort()
	}
	rec := &quicTestCallbacks{}
	q := newTestQUICClient(cfg, []byte{1}, rec)
	if err := q.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := q.HandleData(EncryptionInitial, []byte{mtFinished, 0}); err != nil {
		t.Fatal(err)
	}
	expectAlert(t, q.HandleData(EncryptionInitial, []byte{0, 0}), SSL_AD_UNEXPECTED_MESSAGE)
	if !bytes.Equal(rec.alerts, []byte{SSL_AD_UNEXPECTED_MESSAGE}) {
		t.Fatalf("got QUIC alerts %v", rec.alerts)
	}
	q.Abort()
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	rec = &quicTestCallbacks{}
	q = newTestQUICClient(cfg, []byte{1}, rec)
	if err := q.Start(cancelled); err != context.Canceled || len(rec.flight) > 0 {
		t.Fatalf("ignored cancellation: %v", err)
	}
	q.Abort()
}

func TestQUICZeroRTTRejectOrder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reason earlyDataReason
	}{
		{"retry", earlyDataHelloRetryRequest},
		{"declined", earlyDataPeerDeclined},
		{"not-resumed", earlyDataSessionNotResumed},
		{"accepted", earlyDataAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := earlyConfig()
			cfg.KeyShares = []uint16{GroupX25519}
			callbacks := &quicTestCallbacks{}
			q := newTestQUICClient(cfg, []byte{1}, callbacks)
			q.SetSession(testPSK())
			stage := 0
			handleData := func(level EncryptionLevel, data []byte) error {
				err := q.HandleData(level, data)
				if err != ErrEarlyDataRejected {
					return err
				}
				if stage != 0 || !q.InEarlyData() || q.canWrite() || q.hs.earlySession == nil ||
					q.hs.wait != hsEarlyDataRejected || q.earlyDataReason != tc.reason {
					t.Fatal("transport must see rejection before early session reset")
				}
				stage++
				q.ResetEarlyDataReject()
				if q.InEarlyData() || q.hs.earlySession != nil ||
					q.hs.wait != hsOK || len(q.pendingWrite) != 0 || q.unreportedBytesWritten != 0 {
					t.Fatal("SSL_reset_early_data_reject did not discard the early state")
				}
				stage++
				return q.AdvanceHandshake()
			}

			defer q.Abort()
			if err := q.Start(context.Background()); err != nil {
				t.Fatal(err)
			}
			if !q.InEarlyData() || !q.canWrite() || q.earlyDataReason != earlyDataUnknown {
				t.Fatal("failed to enter early data")
			}
			versions := extForTest(extSupportedVersions, u16(TLS13))
			if tc.reason == earlyDataHelloRetryRequest {
				cookie := extForTest(extCookie, prefixed16([]byte{1}))
				firstFlight := len(callbacks.flight)
				if err := handleData(EncryptionInitial, testServerHello(helloRetryRequest[:], nil, 0x1302, versions, cookie)); err != nil {
					t.Fatal(err)
				}
				if len(callbacks.flight) <= firstFlight || len(q.hs.preSharedKeys) != 0 {
					t.Fatal("expected a second ClientHello without the SHA-256 ticket")
				}
			} else {
				var peer [32]byte
				peer[0] = 9
				share := extForTest(extKeyShare, u16(GroupX25519), prefixed16(peer[:]))
				var psk []byte
				if tc.reason != earlyDataSessionNotResumed {
					psk = extForTest(extPreSharedKey, u16(0))
				}
				hello := testServerHello(bytes.Repeat([]byte{1}, 32), nil, 0x1301, versions, share, psk)
				if err := handleData(EncryptionInitial, hello); err != nil {
					t.Fatal(err)
				}
				if stage != 0 {
					t.Fatal("premature rejection before EncryptedExtensions")
				}
				var early []byte
				if tc.reason == earlyDataAccepted {
					early = extForTest(extEarlyData)
				}
				extensions := prefixed16(alpnForTest("h3"), extForTest(extQUICTransportParameters, []byte{1}), early)
				if err := handleData(EncryptionHandshake, handshakeMessage(mtEncryptedExtensions, extensions)); err != nil {
					t.Fatal(err)
				}
			}
			if q.earlyDataReason != tc.reason {
				t.Fatalf("reason %d, want %d", q.earlyDataReason, tc.reason)
			}
			if tc.reason == earlyDataAccepted {
				if stage != 0 || !q.EarlyDataAccepted() {
					t.Fatal("accepted early data triggered rejection")
				}
			} else if stage != 2 || q.InEarlyData() {
				t.Fatal("missing early rejection notification")
			}
		})
	}
}

func TestQUICSeparatedHandshakeOperations(t *testing.T) {
	for _, early := range []bool{false, true} {
		cfg := earlyConfig()
		rec := &quicTestCallbacks{}
		q := newTestQUICClient(cfg, []byte{1}, rec)
		if early {
			q.SetSession(testPSK())
		}
		if err := q.InitQUIC(context.Background()); err != nil || len(rec.flight) != 0 {
			t.Fatalf("initialization: %v, flight=%d", err, len(rec.flight))
		}
		if err := q.Handshake(); early && err != nil || !early && err != ErrWantRead || len(rec.flight) == 0 {
			t.Fatalf("first handshake step: %v, flight=%d", err, len(rec.flight))
		}
		if q.InEarlyData() != early || q.DidResume() != early {
			t.Fatalf("unexpected early state: %v", q.InEarlyData())
		}
		if err := q.Handshake(); err != ErrWantRead || q.readError != nil {
			t.Fatalf("initial retry: %v", err)
		}
		if len(rec.flushed) != 1 || rec.flushed[0] != len(rec.flight) {
			t.Fatalf("initial flight length %d, flush offsets %v", len(rec.flight), rec.flushed)
		}
		if err := q.ProcessQUICPostHandshake(); err != ERR_R_SHOULD_NOT_HAVE_BEEN_CALLED {
			t.Fatal("post-handshake processing during handshake")
		}
		if err := q.ProvideQUICData(EncryptionInitial, make([]byte, 16385)); err != SSL_R_EXCESSIVE_MESSAGE_SIZE || q.readError != nil || len(rec.alerts) > 0 {
			t.Fatal("oversized QUIC input was not rejected by the transport")
		}
		if err := q.ProvideQUICData(EncryptionHandshake, []byte{1}); err != SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED || q.readError != nil || len(rec.alerts) > 0 {
			t.Fatal("wrong level should be handled by QUIC")
		}
		if err := q.ProvideQUICData(EncryptionInitial, []byte{mtFinished, 0}); err != nil {
			t.Fatal(err)
		}
		if err := q.Handshake(); err != ErrWantRead {
			t.Fatalf("partial input: %v", err)
		}
		if err := q.ProvideQUICData(EncryptionInitial, []byte{0, 0}); err != nil || len(rec.alerts) > 0 {
			t.Fatalf("input processed too early: %v", err)
		}
		err := q.Handshake()
		expectAlert(t, err, SSL_AD_UNEXPECTED_MESSAGE)
		if q.Handshake() != err || !bytes.Equal(rec.alerts, []byte{SSL_AD_UNEXPECTED_MESSAGE}) {
			t.Fatal("failure not preserved")
		}
		q.Abort()
	}
}

func TestSetSessionBeforeHandshakeOnly(t *testing.T) {
	for _, state := range []string{"started", "complete", "released"} {
		t.Run(state, func(t *testing.T) {
			c := testClientConnection(&testOptions{}, nil, nil)
			ticket := testPSK()
			c.SetSession(ticket)
			if c.session != ticket {
				t.Fatal("expected SSL to own the only session reference")
			}
			switch state {
			case "started":
				c.hs.state = stateReadServerHello
			case "complete":
				c.initialHandshakeComplete = true
			case "released":
				c.hs = nil
			}
			defer func() {
				if recover() == nil || c.session != ticket {
					t.Fatal("invalid session replacement succeeded")
				}
			}()
			c.SetSession(nil)
		})
	}
}

func TestTCPSessionVisibility(t *testing.T) {
	ticket := testPSK()
	ticket.isQUIC = false
	c := testClientConnection(earlyConfig(), nil, nil)
	c.SetSession(ticket)
	c.SetShedHandshakeConfig(true)
	if c.GetSession() != ticket || c.GetCurrentCipher() != ticket.Get0Cipher() || c.GetCurrentCipher().ProtocolID() != 0x1301 || !c.HasApplicationSettings() || c.DidResume() {
		t.Fatal("initial session was not visible")
	}
	c.version = TLS13
	c.hs.getNewSession()
	if c.GetSession() != c.hs.newSession || c.GetCurrentCipher() != nil || c.HasApplicationSettings() || c.PeerApplicationSettings() != nil {
		t.Fatal("stale values after rejecting a ticket")
	}
	c.hs.newSession.cipher = GetCipherByValue(0x1302)
	c.hs.newSession.hasApplicationSettings = true
	c.hs.newSession.peerApplicationSettings = []byte{9}
	if c.GetCurrentCipher().ProtocolID() != 0x1302 || !c.HasApplicationSettings() {
		t.Fatal("new session metadata not visible")
	}
	c.PeerApplicationSettings()[0] = 0
	if _, err := c.hs.doFinishClientHandshake(); err != nil {
		t.Fatal(err)
	}
	if c.InInit() || !c.hs.handshakeFinalized {
		t.Fatal("handshake completion still depends on releasing hs")
	}
	c.hs = nil
	c.maybeShedHandshakeConfig()
	if c.GetSession() != c.establishedSession || c.GetCurrentCipher().ProtocolID() != 0x1302 || !bytes.Equal(c.PeerApplicationSettings(), []byte{9}) {
		t.Fatal("established session metadata was lost")
	}
}

func TestConnectionOwnsHandshakeConfig(t *testing.T) {
	cfg := earlyConfig()
	cfg.Groups = []uint16{GroupX25519, GroupP256}
	cfg.KeyShares = []uint16{GroupX25519}
	cfg.VerifySigAlgs = []uint16{SignECDSAP256SHA256}
	cfg.CertCompression = []CertCompression{{ID: 2}}
	cfg.RequestedTrustAnchors = []byte{1, 9}
	c := testClientConnection(cfg, nil, nil)
	ticket := testPSK()
	c.SetSession(ticket)
	if c.hs.wait == hsError {
		t.Fatal(c.hs.handshakeErr)
	}
	c.SetShedHandshakeConfig(true)
	c.maybeShedHandshakeConfig()
	cfg.Groups[0] = 0
	cfg.KeyShares[0] = 0
	cfg.VerifySigAlgs[0] = 0
	cfg.alpnClientProtoList[0] = 0
	cfg.alpsConfigs[0].settings[0] = 1
	cfg.RequestedTrustAnchors[1] = 0
	cfg.CertCompression[0].ID = 0
	copy := c.config
	if copy.Groups[0] != GroupX25519 || copy.KeyShares[0] != GroupX25519 || copy.VerifySigAlgs[0] != SignECDSAP256SHA256 ||
		copy.alpnClientProtoList[0] != 2 || copy.alpsConfigs[0].settings[0] != 0 || copy.RequestedTrustAnchors[1] != 9 || c.ctx.CertCompression[0].ID != 2 {
		t.Fatal("shared mutable handshake configuration")
	}
	c.hs = nil
	c.maybeShedHandshakeConfig()
	if c.session != ticket || c.config != nil || cfg.CustomVerifyCallback == nil {
		t.Fatal("wrong lifetime for config")
	}
	c = testClientConnection(&testOptions{Config: Config{KeyShares: []uint16{}, RequestedTrustAnchors: []byte{}}}, nil, nil)
	if c.config.KeyShares == nil || c.config.RequestedTrustAnchors == nil {
		t.Fatal("explicit empty list lost")
	}
}

func TestConnectionInvalidConfig(t *testing.T) {
	for _, tc := range []struct {
		cfg    testOptions
		reason Reason
	}{
		{testOptions{Config: Config{Groups: []uint16{GroupP256, GroupP256}}}, SSL_R_DUPLICATE_GROUP},
		{testOptions{Config: Config{Groups: []uint16{0x1234}}}, SSL_R_UNSUPPORTED_ELLIPTIC_CURVE},
		{testOptions{Config: Config{Groups: []uint16{0x1234, 0x1234}}}, SSL_R_UNSUPPORTED_ELLIPTIC_CURVE},
		{testOptions{Config: Config{Groups: []uint16{GroupX25519}, KeyShares: []uint16{GroupP256}}}, 0},
		{testOptions{Config: Config{Groups: []uint16{GroupX25519, GroupP256}, KeyShares: []uint16{GroupP256, GroupX25519}}}, 0},
		{testOptions{Config: Config{KeyShares: []uint16{GroupX25519, GroupX25519}}}, SSL_R_DUPLICATE_GROUP},
		{testOptions{Config: Config{RequestedTrustAnchors: []byte{0}}}, SSL_R_INVALID_TRUST_ANCHOR_LIST},
		{testOptions{Config: Config{RequestedTrustAnchors: []byte{2, 2}}}, SSL_R_INVALID_TRUST_ANCHOR_LIST},
		{testOptions{CertCompression: []CertCompression{{ID: 2}, {ID: 2}}}, 0},
		{testOptions{ServerName: "invalid\x00host"}, SSL_R_SSL3_EXT_INVALID_SERVERNAME},
	} {
		_, configErr := newTestClientWithOptions(&tc.cfg, nil)
		ctx := context.Background()
		_, tcpErr := newTestClient(ctx, parseTransport{}, &tc.cfg)
		rec := &quicTestCallbacks{}
		q := newTestQUICClient(&tc.cfg, []byte{1}, rec)
		for _, err := range []error{configErr, tcpErr, q.InitQUIC(ctx)} {
			var alert *AlertError
			var reason Reason
			errors.As(err, &reason)
			if err == nil || errors.As(err, &alert) || reason != tc.reason || len(rec.alerts) != 0 {
				t.Fatalf("invalid configuration %+v: %v, want reason %d and no alert", tc.cfg, err, tc.reason)
			}
		}
	}
}

func TestCertificateVerifyRetryStates(t *testing.T) {
	for _, tc := range []struct {
		name    string
		version uint16
		state   clientState
		state13 client13State
	}{
		{"tls12", TLS12, stateVerifyServerCertificate, 0},
		{"tls12-resume", TLS12, stateReverifyServerCertificate, 0},
		{"tls13", TLS13, stateTLS13, state13ReadServerCertificateVerify},
		{"tls13-resume", TLS13, stateTLS13, state13ServerCertificateReverify},
		{"early", TLS13, stateEarlyReverifyServerCertificate, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := extHandshake(tc.version)
			h.state, h.tls13State = tc.state, tc.state13
			h.newSession.certs = [][]byte{{1}}
			h.ssl.ctx.ReverifyOnResume = true
			h.ssl.hsBuf = handshakeMessage(mtCertificateVerify, []byte{1})
			before := bytes.Clone(h.ssl.hsBuf)
			var result error = ErrWantCertificateVerify
			calls := 0
			h.config.CustomVerifyCallback = func(context.Context, *Conn, *byte) error {
				calls++
				return result
			}
			for i := 0; i < 2; i++ {
				if err := h.ssl.doHandshake(); err != ErrWantCertificateVerify || h.wait != hsOK || h.state != tc.state || h.tls13State != tc.state13 ||
					h.newSession.verifyResult != x509VErrInvalidCall || !bytes.Equal(h.ssl.hsBuf, before) {
					t.Fatalf("suspending verification: err=%v state=%v/%v", err, h.state, h.tls13State)
				}
			}
			result = errors.New("rejected")
			err := h.ssl.doHandshake()
			if !errors.Is(err, result) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) || h.wait != hsError || calls != 3 {
				t.Fatalf("resuming verification: err=%v calls=%d", err, calls)
			}
			if tc.state == stateEarlyReverifyServerCertificate {
				var alert *AlertError
				if errors.As(err, &alert) {
					t.Fatal("sent alert before early data")
				}
			} else {
				expectAlert(t, err, SSL_AD_CERTIFICATE_UNKNOWN)
			}
		})
	}
}

func TestClientCertificateLookupRetry(t *testing.T) {
	for _, version := range []uint16{TLS12, TLS13} {
		h := extHandshake(version)
		h.state = stateSendClientCertificate
		if version == TLS13 {
			h.state = stateTLS13
			h.tls13State = state13SendClientCertificate
		}
		h.certRequest = true
		h.config.CertCallback = func(*Conn) error { return ErrWantX509Lookup }
		state, state13 := h.state, h.tls13State
		for i := 0; i < 2; i++ {
			if err := h.ssl.doHandshake(); err != ErrWantX509Lookup || h.wait != hsOK ||
				h.state != state || h.tls13State != state13 || len(h.ssl.pendingHSData) > 0 || len(h.ssl.pendingFlight) > 0 {
				t.Fatalf("TLS %x lookup: %v, wait=%v", version, err, h.wait)
			}
		}
	}
}

func TestQUICHandshakeSessionPrecedence(t *testing.T) {
	ticket := testPSK()
	ticket.groupID = GroupX25519
	ticket.peerSignatureAlgorithm = 0x0403
	q := newTestQUICClient(earlyConfig(), []byte{1}, &quicTestCallbacks{})
	q.SetSession(ticket)
	defer q.Abort()
	if q.GetSession() != ticket || q.DidResume() || q.Version() != TLS12 || !q.InInit() {
		t.Fatal("pre-handshake ticket lookup")
	}
	selected := testPSK()
	selected.cipher = GetCipherByValue(0x1302)
	selected.groupID = GroupX25519MLKEM768
	selected.peerSignatureAlgorithm = 0x0804
	selected.peerApplicationSettings = []byte{9}
	q.hs.newSession = selected
	if q.GetSession() != selected || q.GetCurrentCipher().ProtocolID() != 0x1302 ||
		q.CurveID() != GroupX25519MLKEM768 || q.PeerSignatureAlgorithm() != 0x0804 {
		t.Fatal("new session did not supersede the offered ticket")
	}
	q.hs.earlySession = ticket
	if q.GetSession() != ticket || q.GetCurrentCipher().ProtocolID() != 0x1301 || q.DidResume() {
		t.Fatal("early ticket must be visible during certificate reverification")
	}
	q.hs.inEarlyData = true
	if !q.DidResume() || q.NegotiatedProtocol() != "h3" || q.Version() != TLS13 || !q.HasApplicationSettings() ||
		q.CurveID() != GroupX25519 || q.PeerSignatureAlgorithm() != 0x0403 || q.ECHAccepted() || !q.InInit() {
		t.Fatal("early session status")
	}
	q.establishedSession = selected
	if q.GetSession() != selected || q.GetCurrentCipher().ProtocolID() != 0x1302 || !bytes.Equal(q.PeerApplicationSettings(), []byte{9}) {
		t.Fatal("established session must take precedence")
	}
	q.version = TLS12
	q.hs.wait = hsEarlyDataRejected
	if q.Version() != TLS13 {
		t.Fatal("early version changed before resetting rejection")
	}
	q.ResetEarlyDataReject()
	if q.Version() != TLS12 {
		t.Fatal("rejected ticket still determined the version")
	}
	q.version = TLS13
	q.hs.handshakeFinalized = true
	if q.InInit() || q.CurveID() != GroupX25519MLKEM768 || q.PeerSignatureAlgorithm() != 0x0804 || q.ECHAccepted() {
		t.Fatal("finalized session state during cache callback")
	}
	q.hs = nil
	q.sessionReused = true
	if !q.DidResume() || q.InEarlyData() || q.InInit() {
		t.Fatal("post-handshake state")
	}
}

func TestEmptyNegotiatedParameters(t *testing.T) {
	var c Conn
	if c.InInit() || c.CurveID() != 0 || c.PeerSignatureAlgorithm() != 0 || c.ECHAccepted() {
		t.Fatal("unconfigured connection reported negotiated parameters")
	}
}

// Low-level tests inject both context and connection options, including
// malformed lists. The production handshaker sets them on SSL directly.
func newTestQUICClient(config *testOptions, localParams []byte, callbacks QUICMethod) *Conn {
	if config == nil {
		return &Conn{ssl3State: ssl3State{readError: errors.New("TLS: missing QUIC config")}}
	}
	c, err := newTestClientWithOptions(config, callbacks)
	if err != nil {
		return &Conn{ssl3State: ssl3State{readError: err}}
	}
	c.SetConnectState()
	c.config.SetQUICTransportParams(localParams)
	return c
}

// A callback can itself report another TLS connection's diagnostics. Only
// this handshake's chosen alert may go on the wire.
func TestQUICCallbackAlertOwnership(t *testing.T) {
	cause := fail(SSL_AD_HANDSHAKE_FAILURE, errors.New("other connection"))
	cfg := earlyConfig()
	cfg.CustomVerifyCallback = func(context.Context, *Conn, *byte) error {
		return errors.Join(cause, errors.New("rejected"))
	}
	rec := new(quicTestCallbacks)
	q := newTestQUICClient(cfg, []byte{1}, rec)
	defer q.Abort()
	q.SetSession(testPSK())
	if err := q.Start(context.Background()); !errors.Is(err, cause) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) {
		t.Fatalf("early verification error = %v", err)
	}
	if len(rec.alerts) != 0 || q.writeShutdown != shutdownNone {
		t.Fatalf("early verification sent %v", rec.alerts)
	}
}

func TestVerifyPeerCertSendsAlertAtSource(t *testing.T) {
	for _, mode := range []string{"verify", "reverify", "early", "verify-alert", "reverify-alert", "early-alert"} {
		t.Run(mode, func(t *testing.T) {
			h := extHandshake(TLS13)
			h.newSession.certs = [][]byte{{1}}
			rec := new(quicTestCallbacks)
			h.ssl.quicMethod = rec
			cause := fail(SSL_AD_HANDSHAKE_FAILURE, errors.New("other connection"))
			mode, override := strings.CutSuffix(mode, "-alert")
			h.config.CustomVerifyCallback = func(_ context.Context, _ *Conn, outAlert *byte) error {
				if *outAlert != SSL_AD_CERTIFICATE_UNKNOWN {
					t.Fatalf("initial alert = %d", *outAlert)
				}
				if override {
					*outAlert = SSL_AD_BAD_CERTIFICATE
				}
				return cause
			}
			var err error
			if mode == "verify" {
				err = h.verifyPeerCert()
			} else {
				err = h.reverifyPeerCert(mode != "early")
			}
			if !errors.Is(err, cause) || !errors.Is(err, SSL_R_CERTIFICATE_VERIFY_FAILED) {
				t.Fatal(err)
			}
			want := []byte{SSL_AD_CERTIFICATE_UNKNOWN}
			if override {
				want[0] = SSL_AD_BAD_CERTIFICATE
			}
			if mode == "early" {
				want = nil
			}
			if !bytes.Equal(rec.alerts, want) {
				t.Fatalf("alerts = %v, want %v", rec.alerts, want)
			}
		})
	}
}

func TestClientCertificateCallbackErrorAlert(t *testing.T) {
	for _, version := range []uint16{TLS12, TLS13} {
		h := extHandshake(version)
		h.state = stateSendClientCertificate
		if version == TLS13 {
			h.state = stateTLS13
			h.tls13State = state13SendClientCertificate
		}
		h.certRequest = true
		cause := errors.New("certificate callback failed")
		h.config.CertCallback = func(*Conn) error { return cause }
		var wire bytes.Buffer
		h.ssl.transport = &boundedBIO{out: &wire, credit: 100}
		err := h.ssl.doHandshake()
		if !errors.Is(err, cause) || !errors.Is(err, SSL_R_CERT_CB_ERROR) {
			t.Fatalf("TLS %x: %v", version, err)
		}
		if h.ssl.doHandshake() != err || wire.Len() != 7 || wire.Bytes()[0] != recordAlert ||
			wire.Bytes()[5] != alertFatal || wire.Bytes()[6] != SSL_AD_INTERNAL_ERROR {
			t.Fatalf("TLS %x wire=%x", version, wire.Bytes())
		}
	}
}
