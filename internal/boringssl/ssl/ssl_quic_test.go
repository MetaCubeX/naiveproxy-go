package ssl

import (
	"context"
	"errors"
	"net"
	"testing"
)

// Tests which do not model QUICHE's event loop can hand bytes directly to
// the client and wait until it needs more input.
func (q *QUICConn) Start(ctx context.Context) error {
	if err := q.Init(ctx); err != nil {
		return err
	}
	return q.AdvanceHandshake()
}

func (q *QUICConn) HandleData(level EncryptionLevel, data []byte) error {
	// Only this transport stand-in retains input errors on behalf of
	// QUICHE's parser. SSL_provide_quic_data itself does not retain them.
	if q.readErr != nil {
		return q.readErr
	}
	if err := q.ProvideQUICData(level, data); err != nil {
		if !q.started || q.closed {
			return err
		}
		q.setReadError(err)
		return err
	}
	if q.hs != nil {
		return q.AdvanceHandshake()
	}
	return q.ProcessQUICPostHandshake()
}

func (q *QUICConn) AdvanceHandshake() error {
	err := q.DoHandshake()
	if err == ErrWantRead {
		return nil
	}
	return err
}

type retryFlushCallbacks struct {
	quicTestCallbacks
	firstError error
}

func (cb *retryFlushCallbacks) FlushFlight() error {
	err := cb.quicTestCallbacks.FlushFlight()
	if len(cb.flushed) == 1 {
		return cb.firstError
	}
	return err
}

func TestQUICFlushFailureKeepsHandshakeWait(t *testing.T) {
	cb := &retryFlushCallbacks{firstError: errors.New("QUIC flush failed")}
	q := newTestQUICClient(earlyConfig(), []byte{1}, cb)
	defer q.Close()
	if err := q.Init(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := q.DoHandshake(); !errors.Is(err, cb.firstError) || !errors.Is(err, SSL_R_QUIC_INTERNAL_ERROR) {
		t.Fatalf("initial flush: %v", err)
	}
	if err := q.DoHandshake(); err != ErrWantRead || len(cb.flushed) != 2 || cb.flushed[0] != cb.flushed[1] || cb.flushed[0] == 0 {
		t.Fatalf("retry: %v, flush offsets %v", err, cb.flushed)
	}
}

func TestQUICInputAfterHandshakeError(t *testing.T) {
	cb := new(quicTestCallbacks)
	q := newTestQUICClient(earlyConfig(), []byte{1}, cb)
	defer q.Close()
	if err := q.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	finished := handshakeMessage(mtFinished, nil)
	if err := q.ProvideQUICData(EncryptionInitial, finished); err != nil {
		t.Fatal(err)
	}
	saved := q.DoHandshake()
	expectAlert(t, saved, SSL_AD_UNEXPECTED_MESSAGE)
	if err := q.ProvideQUICData(EncryptionHandshake, finished); err != SSL_R_WRONG_ENCRYPTION_LEVEL_RECEIVED {
		t.Fatalf("wrong level after handshake failure: %v", err)
	}
	if err := q.ProvideQUICData(EncryptionInitial, finished); err != nil {
		t.Fatalf("queuing input advanced the handshake: %v", err)
	}
	if err := q.DoHandshake(); err != saved || q.readErr != nil || len(cb.alerts) != 1 {
		t.Fatalf("repeated handshake: %v, saved read error: %v, alerts: %v", err, q.readErr, cb.alerts)
	}
	q.Close()
	if q.DoHandshake() != net.ErrClosed || q.ProvideQUICData(EncryptionInitial, nil) != net.ErrClosed || q.ProcessQUICPostHandshake() != net.ErrClosed {
		t.Fatal("host close did not end QUIC operations")
	}
}
