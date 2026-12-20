// Copyright (c) 2012 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_framer.cc in NaiveProxy v154.0.8037.49-5.

package core

import (
	"math"
	"strconv"
	"strings"

	"github.com/metacubex/naiveproxy-go/internal/quiche/common"
)

const maxErrorStringLength = 256

func truncateErrorString(errorString string) string {
	if len(errorString) <= maxErrorStringLength {
		return errorString
	}
	return errorString[:maxErrorStringLength]
}

func truncatedErrorStringSize(errorString string) int {
	if len(errorString) < maxErrorStringLength {
		return len(errorString)
	}
	return maxErrorStringLength
}

func generateErrorString(initialErrorString string, errorCode quicErrorCode) string {
	if errorCode == qIETFGQUICErrorMissing {
		return initialErrorString
	}
	return strconv.FormatUint(uint64(errorCode), 10) + ":" + initialErrorString
}

func maybeExtractQuicErrorCode(frame *ConnectionError) {
	// Only the first field of StrSplit is parsed. Preserve every subsequent
	// colon in the phrase, including a trailing empty field.
	prefix, phrase, found := strings.Cut(frame.Reason, ":")
	var extractedErrorCode uint64
	if !found || !common.IsAllDigits(prefix) || !common.SimpleAtoi(prefix, &extractedErrorCode) ||
		extractedErrorCode > math.MaxUint32 {
		if !frame.Application && frame.Code == 0 {
			frame.internal = qNoError
		} else {
			frame.internal = qIETFGQUICErrorMissing
		}
		return
	}
	frame.Reason = phrase
	frame.internal = quicErrorCode(extractedErrorCode)
}
