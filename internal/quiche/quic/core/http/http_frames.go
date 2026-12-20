// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/http_frames.h in NaiveProxy v154.0.8037.49-5.

package http

type FrameType uint64

const (
	Data                        FrameType = 0x0
	Headers                     FrameType = 0x1
	CancelPush                  FrameType = 0x3
	Settings                    FrameType = 0x4
	PushPromise                 FrameType = 0x5
	GoAway                      FrameType = 0x7
	Origin                      FrameType = 0xc
	MaxPushID                   FrameType = 0xd
	AcceptCH                    FrameType = 0x89
	PriorityUpdateRequestStream FrameType = 0xf0700
	WebTransportStream          FrameType = 0x41
	Metadata                    FrameType = 0x4d
)

type SettingsFrame map[uint64]uint64

func (s SettingsFrame) clone() SettingsFrame {
	settings := make(SettingsFrame, len(s))
	for id, value := range s {
		settings[id] = value
	}
	return settings
}

type GoAwayFrame struct{ ID uint64 }

type OriginFrame struct{ Origins []string }

type PriorityUpdateFrame struct {
	PrioritizedElementID uint64
	PriorityFieldValue   string
}

type AcceptCHPair struct{ Origin, Value string }

type AcceptCHFrame struct{ Entries []AcceptCHPair }
