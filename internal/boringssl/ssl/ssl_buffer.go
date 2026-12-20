// Copyright The BoringSSL Authors
// SPDX-License-Identifier: Apache-2.0
// See licenses/boringssl.txt.
// Go translation of ssl/ssl_buffer.cc in NaiveProxy v154.0.8037.49-5.

package ssl

import (
	"io"
	"sync"
)

// SSLBuffer::EnsureCap keeps the initial record header inline. Use the
// Go allocator for smaller records and recycle full-size records. A peek
// of one short record must not pin a maximum-size buffer on an idle socket.
type recordStorage [recordHeaderLength + maxEncryptedLength]byte

var freeRecordStorage = sync.Pool{New: func() any { return new(recordStorage) }}

func releaseRecordStorage(p *recordStorage) {
	// Open decrypts in place. No plaintext may cross pool users.
	*p = recordStorage{}
	freeRecordStorage.Put(p)
}

// The slice carries SSLBuffer's offset, size and capacity. Go crypto
// primitives take byte slices without an alignment requirement.
type sslBuffer struct {
	data      []byte
	storage   *recordStorage
	inlineBuf [recordHeaderLength]byte
}

func (b *sslBuffer) clear() {
	if b.storage != nil {
		releaseRecordStorage(b.storage)
		b.storage = nil
	}
	b.data = nil
}

func (b *sslBuffer) ensureCap(newCap int) error {
	const ssl3AlignPayload = 8
	if newCap < 0 || newCap > 0xffff-(ssl3AlignPayload-1) {
		return ERR_R_INTERNAL_ERROR
	}
	if cap(b.data) >= newCap {
		return nil
	}
	var buf []byte
	var storage *recordStorage
	switch {
	case newCap <= len(b.inlineBuf):
		buf = b.inlineBuf[:newCap:newCap]
	case newCap >= maxPlainLength && newCap <= len(recordStorage{}):
		storage = freeRecordStorage.Get().(*recordStorage)
		buf = storage[:newCap:newCap]
	default:
		buf = make([]byte, newCap)
	}
	copy(buf, b.data)
	if b.storage != nil {
		releaseRecordStorage(b.storage)
	}
	b.data = buf[:len(b.data)]
	b.storage = storage
	return nil
}

func (b *sslBuffer) remaining() []byte { return b.data[len(b.data):cap(b.data)] }

func (b *sslBuffer) didWrite(n int) {
	if n < 0 || n > cap(b.data)-len(b.data) {
		panic("invalid TLS buffer write size")
	}
	b.data = b.data[:len(b.data)+n]
}

func (b *sslBuffer) consume(n int) {
	b.data = b.data[n:]
}

func (b *sslBuffer) discardConsumed() {
	if len(b.data) == 0 {
		b.clear()
	}
}

func (c *connection) tlsReadBufferExtendTo(size int) error {
	buf := &c.readBuffer
	if size > cap(buf.data) {
		return SSL_R_BUFFER_TOO_SMALL
	}
	emptyReads := 0
	for len(buf.data) < size {
		n, err := c.transport.Read(buf.data[len(buf.data):size:size])
		buf.didWrite(n)
		// A Go Reader may return the final bytes together with EOF.
		if err != nil && len(buf.data) < size {
			if err == io.EOF && len(buf.data) != 0 {
				return io.ErrUnexpectedEOF
			}
			return err
		}
		if n == 0 {
			emptyReads++
			if emptyReads >= 100 {
				return io.ErrNoProgress
			}
		} else {
			emptyReads = 0
		}
	}
	return nil
}

func (c *connection) readBufferExtendTo(size int) error {
	c.readBuffer.discardConsumed()
	if err := c.readBuffer.ensureCap(size); err != nil {
		return err
	}
	if c.transport == nil {
		return SSL_R_BIO_NOT_SET
	}
	err := c.tlsReadBufferExtendTo(size)
	if err != nil {
		c.readBuffer.discardConsumed()
	}
	return err
}

// handleOpenRecord returns whether to retry with the next or extended
// record. A successful open lends its storage to pendingAppData until
// SSL_read consumes it.
func (c *connection) handleOpenRecord(ret openRecordResult, consumed int, alert byte, err error) (bool, error) {
	if ret != openRecordPartial {
		c.readBuffer.consume(consumed)
	}
	if ret != openRecordSuccess {
		c.readBuffer.discardConsumed()
	}
	switch ret {
	case openRecordSuccess:
		return false, nil
	case openRecordPartial:
		if err := c.readBufferExtendTo(consumed); err != nil {
			return false, err
		}
		return true, nil
	case openRecordDiscard:
		return true, nil
	case openRecordCloseNotify:
		return false, io.EOF
	case openRecordError:
		if alert != 0 {
			c.sendAlert(alertFatal, alert)
		}
	}
	return false, err
}

func (c *connection) tlsWriteBufferFlush() error {
	buf := &c.writeBuffer
	for len(buf.data) != 0 {
		n, err := c.transport.Write(buf.data[:len(buf.data):len(buf.data)])
		buf.consume(n)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	buf.clear()
	return nil
}

func (c *connection) writeBufferFlush() error {
	if c.transport == nil {
		return SSL_R_BIO_NOT_SET
	}
	return c.tlsWriteBufferFlush()
}
