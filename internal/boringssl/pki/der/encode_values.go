// Copyright 2016 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of BoringSSL pki/encode_values.cc at ac39ea6853833c1f18fd23614091d11855e71752.

package der

import "github.com/metacubex/naiveproxy-go/internal/boringssl/crypto/asn1"

func writeFourDigit(value uint16, out []byte) bool {
	if value >= 10000 {
		return false
	}
	out[3] = '0' + byte(value%10)
	value /= 10
	out[2] = '0' + byte(value%10)
	value /= 10
	out[1] = '0' + byte(value%10)
	value /= 10
	out[0] = '0' + byte(value)
	return true
}

func writeTwoDigit(value uint8, out []byte) bool {
	if value >= 100 {
		return false
	}
	out[0] = '0' + value/10
	out[1] = '0' + value%10
	return true
}

func EncodePosixTimeAsGeneralizedTime(posixTime int64, generalizedTime *GeneralizedTime) bool {
	var tmpTM asn1.TM
	if !asn1.PosixToTM(posixTime, &tmpTM) {
		return false
	}
	generalizedTime.Year = uint16(tmpTM.Year + 1900)
	generalizedTime.Month = uint8(tmpTM.Mon + 1)
	generalizedTime.Day = uint8(tmpTM.MDay)
	generalizedTime.Hours = uint8(tmpTM.Hour)
	generalizedTime.Minutes = uint8(tmpTM.Min)
	generalizedTime.Seconds = uint8(tmpTM.Sec)
	return true
}

func GeneralizedTimeToPosixTime(generalized GeneralizedTime, result *int64) bool {
	var tmpTM asn1.TM
	tmpTM.Year = int32(generalized.Year) - 1900
	tmpTM.Mon = int32(generalized.Month) - 1
	tmpTM.MDay = int32(generalized.Day)
	tmpTM.Hour = int32(generalized.Hours)
	tmpTM.Min = int32(generalized.Minutes)
	tmpTM.Sec = int32(generalized.Seconds)
	if tmpTM.Sec == 60 {
		tmpTM.Sec = 59
	}
	return asn1.TMToPosix(&tmpTM, result)
}

func EncodeGeneralizedTime(t GeneralizedTime, out *[15]byte) bool {
	if !writeFourDigit(t.Year, out[:]) ||
		!writeTwoDigit(t.Month, out[4:]) ||
		!writeTwoDigit(t.Day, out[6:]) ||
		!writeTwoDigit(t.Hours, out[8:]) ||
		!writeTwoDigit(t.Minutes, out[10:]) ||
		!writeTwoDigit(t.Seconds, out[12:]) {
		return false
	}
	out[14] = 'Z'
	return true
}

func EncodeUTCTime(t GeneralizedTime, out *[13]byte) bool {
	if !t.InUTCTimeRange() {
		return false
	}
	year := t.Year - 1900
	if year >= 100 {
		year -= 100
	}
	if !writeTwoDigit(uint8(year), out[:]) ||
		!writeTwoDigit(t.Month, out[2:]) ||
		!writeTwoDigit(t.Day, out[4:]) ||
		!writeTwoDigit(t.Hours, out[6:]) ||
		!writeTwoDigit(t.Minutes, out[8:]) ||
		!writeTwoDigit(t.Seconds, out[10:]) {
		return false
	}
	out[12] = 'Z'
	return true
}
