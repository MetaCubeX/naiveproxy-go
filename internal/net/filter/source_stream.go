// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/filter/source_stream.h and net/filter/source_stream_type.h in NaiveProxy v154.0.8037.49-5.

package filter

type SourceStreamType int

const (
	Brotli SourceStreamType = iota
	Deflate
	Gzip
	Zstd
	Unknown
	None
)

// SourceStream delivers a single net::SourceStream::Read result. Positive
// sizes are data, zero is end of stream and a non-nil error is a failure.
type SourceStream interface {
	ReadData(dest []byte) (int, error)
}
