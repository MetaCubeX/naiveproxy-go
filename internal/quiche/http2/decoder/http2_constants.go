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
	Data FrameType = iota
	Headers
	Priority
	RstStream
	Settings
	PushPromise
	Ping
	GoAway
	WindowUpdate
	Continuation
	AltSvc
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
	NoError ErrorCode = iota
	ProtocolError
	InternalError
	FlowControlError
	SettingsTimeout
	StreamClosed
	FrameSizeError
	RefusedStream
	Cancel
	CompressionError
	ConnectError
	EnhanceYourCalm
	InadequateSecurity
	HTTP11Required
)

func (c ErrorCode) Supported() bool { return c <= HTTP11Required }

type SettingsParameter uint16

const (
	HeaderTableSize SettingsParameter = iota + 1
	EnablePush
	MaxConcurrentStreams
	InitialWindowSize
	MaxFrameSize
	MaxHeaderListSize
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
