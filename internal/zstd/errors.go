// Copyright (c) Meta Platforms, Inc. and affiliates. All rights reserved.
// BSD license. See licenses/zstd.txt.
// Go translation of third_party/zstd/src/lib/zstd_errors.h in NaiveProxy v154.0.8037.49-5.

package zstd

// The library returns (size_t)-code. The Go version returns int so that
// callers can directly distinguish negative errors from byte counts.
const (
	errGeneric                     = -1
	errPrefixUnknown               = -10
	errFrameParameterUnsupported   = -14
	ErrWindowTooLarge              = -16
	errCorruption                  = -20
	errChecksumWrong               = -22
	errLiteralsHeaderWrong         = -24
	errDictionaryCorrupted         = -30
	errDictionaryWrong             = -32
	errParameterUnsupported        = -40
	errParameterOutOfBound         = -42
	errTableLogTooLarge            = -44
	errMaxSymbolValueTooLarge      = -46
	errMaxSymbolValueTooSmall      = -48
	errStageWrong                  = -60
	errDstSizeTooSmall             = -70
	errSrcSizeWrong                = -72
	errNoForwardProgressDestFull   = -80
	errNoForwardProgressInputEmpty = -82
)
