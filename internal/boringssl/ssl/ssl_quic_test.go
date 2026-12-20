package ssl

import "context"

// Tests which do not model QUICHE's event loop can hand bytes directly to
// the client and wait until it needs more input.
func (q *QUICConn) Start(ctx context.Context) error {
	if err := q.Init(ctx); err != nil {
		return err
	}
	return q.AdvanceHandshake()
}

func (q *QUICConn) HandleData(level EncryptionLevel, data []byte) error {
	if err := q.ProvideQUICData(level, data); err != nil {
		if !q.started || q.readErr != nil || q.writeShutdown.Load() != shutdownNone {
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
