// Copyright The Chromium Authors. All rights reserved.
// Use of this source code is governed by the BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/http/http_constants.{h,cc} in NaiveProxy v154.0.8037.49-5.

package http

import "strconv"

const (
	ControlStream                    uint64 = 0
	ServerPushStream                 uint64 = 1
	QpackEncoderStream               uint64 = 2
	QpackDecoderStream               uint64 = 3
	WebTransportUnidirectionalStream uint64 = 0x54
	StaticUnidirectionalStreamCount         = 3
)

const (
	SettingsQpackMaxTableCapacity      uint64 = 0x01
	SettingsMaxFieldSectionSize        uint64 = 0x06
	SettingsQpackBlockedStreams        uint64 = 0x07
	SettingsH3DatagramDraft04          uint64 = 0xffd277
	SettingsH3Datagram                 uint64 = 0x33
	SettingsWebTransDraft00            uint64 = 0x2b603742
	SettingsWebTransMaxSessionsDraft07 uint64 = 0xc671706a
	SettingsEnableConnectProtocol      uint64 = 0x08
	SettingsEnableMetadata             uint64 = 0x4d44
)

const (
	DefaultQpackMaxDynamicTableCapacity = 64 * 1024
	DefaultMaxUncompressedHeaderSize    = 16 * 1024
	DefaultMaximumBlockedStreams        = 100
)

func h3SettingsToString(identifier uint64) string {
	switch identifier {
	case SettingsQpackMaxTableCapacity:
		return "SETTINGS_QPACK_MAX_TABLE_CAPACITY"
	case SettingsMaxFieldSectionSize:
		return "SETTINGS_MAX_FIELD_SECTION_SIZE"
	case SettingsQpackBlockedStreams:
		return "SETTINGS_QPACK_BLOCKED_STREAMS"
	case SettingsH3DatagramDraft04:
		return "SETTINGS_H3_DATAGRAM_DRAFT04"
	case SettingsH3Datagram:
		return "SETTINGS_H3_DATAGRAM"
	case SettingsWebTransDraft00:
		return "SETTINGS_WEBTRANS_DRAFT00"
	case SettingsWebTransMaxSessionsDraft07:
		return "SETTINGS_WEBTRANS_MAX_SESSIONS_DRAFT07"
	case SettingsEnableConnectProtocol:
		return "SETTINGS_ENABLE_CONNECT_PROTOCOL"
	case SettingsEnableMetadata:
		return "SETTINGS_ENABLE_METADATA"
	}
	return "UNSUPPORTED_SETTINGS_TYPE(" + strconv.FormatUint(identifier, 10) + ")"
}
