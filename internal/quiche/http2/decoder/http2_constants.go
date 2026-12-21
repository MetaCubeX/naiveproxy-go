// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/http2/core/http2_constants.{h,cc} in NaiveProxy v154.0.8037.49-5.

package decoder

import (
	"sync"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

type FrameType uint8

const (
	Data           FrameType = 0
	Headers        FrameType = 1
	Priority       FrameType = 2
	RstStream      FrameType = 3
	Settings       FrameType = 4
	PushPromise    FrameType = 5
	Ping           FrameType = 6
	GoAway         FrameType = 7
	WindowUpdate   FrameType = 8
	Continuation   FrameType = 9
	AltSvc         FrameType = 10
	PriorityUpdate FrameType = 16
)

func (t FrameType) Supported() bool { return t <= AltSvc || t == PriorityUpdate }

const (
	FlagEndStream  byte = 0x01
	FlagAck        byte = 0x01
	FlagEndHeaders byte = 0x04
	FlagPadded     byte = 0x08
	FlagPriority   byte = 0x20
)

type ErrorCode uint32

const (
	NoError            ErrorCode = 0x0
	ProtocolError      ErrorCode = 0x1
	InternalError      ErrorCode = 0x2
	FlowControlError   ErrorCode = 0x3
	SettingsTimeout    ErrorCode = 0x4
	StreamClosed       ErrorCode = 0x5
	FrameSizeError     ErrorCode = 0x6
	RefusedStream      ErrorCode = 0x7
	Cancel             ErrorCode = 0x8
	CompressionError   ErrorCode = 0x9
	ConnectError       ErrorCode = 0xa
	EnhanceYourCalm    ErrorCode = 0xb
	InadequateSecurity ErrorCode = 0xc
	HTTP11Required     ErrorCode = 0xd
)

func (c ErrorCode) Supported() bool { return c <= HTTP11Required }

type SettingsParameter uint16

const (
	HeaderTableSize      SettingsParameter = 0x1
	EnablePush           SettingsParameter = 0x2
	MaxConcurrentStreams SettingsParameter = 0x3
	InitialWindowSize    SettingsParameter = 0x4
	MaxFrameSize         SettingsParameter = 0x5
	MaxHeaderListSize    SettingsParameter = 0x6
)

const (
	StreamIDMask             = 0x7fffffff
	DefaultHeaderTableSize   = 4096
	DefaultEnablePush        = true
	DefaultInitialWindowSize = 65535
	MaximumWindowSize        = 0x7fffffff
	DefaultMaxFrameSize      = 16384
	MinimumMaxFrameSize      = 16384
	MaximumMaxFrameSize      = (1 << 24) - 1
)

// InvalidHeaderSet uses QUICHE's case-insensitive key comparison.
type InvalidHeaderSet struct {
	names map[string]struct{}
}

func (s *InvalidHeaderSet) Contains(name string) bool {
	var hash common.StringPieceCaseHash
	_, ok := s.names[string(hash.Key(name))]
	return ok
}

var http2InvalidHeaderNames = [...]string{
	"connection", "host", "keep-alive", "proxy-connection", "transfer-encoding", "",
}

var invalidHeaderSet *InvalidHeaderSet
var initInvalidHeaderSet sync.Once

func GetInvalidHttp2HeaderSet() *InvalidHeaderSet {
	initInvalidHeaderSet.Do(func() {
		invalidHeaderSet = &InvalidHeaderSet{names: make(map[string]struct{}, len(http2InvalidHeaderNames))}
		var hash common.StringPieceCaseHash
		for _, name := range http2InvalidHeaderNames {
			invalidHeaderSet.names[string(hash.Key(name))] = struct{}{}
		}
	})
	return invalidHeaderSet
}
