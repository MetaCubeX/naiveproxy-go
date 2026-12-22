package ssl

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Tests which do not model QUICHE's event loop can hand bytes directly to
// the client and wait until it needs more input.
func (q *Conn) Start(ctx context.Context) error {
	if err := q.InitQUIC(ctx); err != nil {
		return err
	}
	return q.AdvanceHandshake()
}

func (q *Conn) HandleData(level EncryptionLevel, data []byte) error {
	// Only this transport stand-in retains input errors on behalf of
	// QUICHE's parser. SSL_provide_quic_data itself does not retain them.
	if q.readError != nil {
		return q.readError
	}
	if q.InInit() && q.hs.ctx == nil {
		return errors.New("TLS: QUIC handshake not started")
	}
	if err := q.ProvideQUICData(level, data); err != nil {
		q.setReadError(err)
		return err
	}
	if q.hs != nil {
		return q.AdvanceHandshake()
	}
	return q.ProcessQUICPostHandshake()
}

func (q *Conn) AdvanceHandshake() error {
	err := q.Handshake()
	if err == ErrWantRead {
		return nil
	}
	return err
}

type retryFlushCallbacks struct{ quicTestCallbacks }

func (cb *retryFlushCallbacks) FlushFlight(conn *Conn) bool {
	return cb.quicTestCallbacks.FlushFlight(conn) && len(cb.flushed) > 1
}

func TestQUICFlushFailureKeepsHandshakeWait(t *testing.T) {
	cb := new(retryFlushCallbacks)
	q := newTestQUICClient(earlyConfig(), []byte{1}, cb)
	defer q.Abort()
	if err := q.InitQUIC(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := q.Handshake(); err != SSL_R_QUIC_INTERNAL_ERROR {
		t.Fatalf("initial flush: %v", err)
	}
	if err := q.Handshake(); err != ErrWantRead || len(cb.flushed) != 2 || cb.flushed[0] != cb.flushed[1] || cb.flushed[0] == 0 {
		t.Fatalf("retry: %v, flush offsets %v", err, cb.flushed)
	}
}

func TestProvideQUICDataBeforeHandshake(t *testing.T) {
	callbacks := new(quicTestCallbacks)
	q := newTestQUICClient(earlyConfig(), []byte{1}, callbacks)
	defer q.Abort()
	finished := handshakeMessage(mtFinished, nil)
	if err := q.ProvideQUICData(EncryptionInitial, finished); err != nil || len(callbacks.flight) > 0 {
		t.Fatalf("queuing input: %v, flight=%d", err, len(callbacks.flight))
	}
	expectAlert(t, q.Start(context.Background()), SSL_AD_UNEXPECTED_MESSAGE)
}

func TestQUICInputAfterHandshakeError(t *testing.T) {
	cb := new(quicTestCallbacks)
	q := newTestQUICClient(earlyConfig(), []byte{1}, cb)
	defer q.Abort()
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	finished := handshakeMessage(mtFinished, nil)
	if err := q.ProvideQUICData(EncryptionInitial, finished); err != nil {
		t.Fatal(err)
	}
	saved := q.Handshake()
	expectAlert(t, saved, SSL_AD_UNEXPECTED_MESSAGE)
	if err := q.ProvideQUICData(EncryptionHandshake, finished); err != SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED {
		t.Fatalf("wrong level after handshake failure: %v", err)
	}
	if err := q.ProvideQUICData(EncryptionInitial, finished); err != nil {
		t.Fatalf("queuing input advanced the handshake: %v", err)
	}
	if err := q.Handshake(); err != saved || q.readError != nil || len(cb.alerts) != 1 {
		t.Fatalf("repeated handshake: %v, saved read error: %v, alerts: %v", err, q.readError, cb.alerts)
	}
	q.Abort()
	if q.Handshake() != net.ErrClosed || q.ProvideQUICData(EncryptionInitial, nil) != net.ErrClosed || q.ProcessQUICPostHandshake() != net.ErrClosed {
		t.Fatal("host close did not end QUIC operations")
	}
}
