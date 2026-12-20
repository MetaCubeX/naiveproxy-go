// Copyright 2022 The BoringSSL Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Go translation of crypto/asn1/posix_time.cc at ac39ea6853833c1f18fd23614091d11855e71752.

// Package asn1 converts between certificate dates and POSIX time.
package asn1

import "math"

const (
	secondsPerHour = 3600
	secondsPerDay  = 24 * secondsPerHour
	minPosixTime   = -62167219200
	maxPosixTime   = 253402300799
)

// TM uses the struct tm convention. Year is relative to 1900 and January is zero.
type TM struct{ Year, Mon, MDay, Hour, Min, Sec int32 }

func isValidDate(year, month, day int64) bool {
	if day < 1 || month < 1 || year < 0 || year > 9999 {
		return false
	}
	switch month {
	case 1, 3, 5, 7, 8, 10, 12:
		return day > 0 && day <= 31
	case 4, 6, 9, 11:
		return day > 0 && day <= 30
	case 2:
		if year%4 == 0 && year%100 != 0 || year%400 == 0 {
			return day > 0 && day <= 29
		} else {
			return day > 0 && day <= 28
		}
	default:
		return false
	}
}

func isValidTime(hours, minutes, seconds int64) bool {
	if hours < 0 || minutes < 0 || seconds < 0 || hours > 23 || minutes > 59 || seconds > 59 {
		return false
	}
	return true
}

func isValidPosixTime(t int64) bool { return minPosixTime <= t && t <= maxPosixTime }

func posixTimeFromUTC(year, month, day, hours, minutes, seconds int64, out *int64) bool {
	if !isValidDate(year, month, day) || !isValidTime(hours, minutes, seconds) {
		return false
	}
	if month <= 2 {
		year-- // Begin on March 1 so the leap day is at the end of the year.
	}
	era := year / 400
	if year < 0 {
		era = (year - 399) / 400
	}
	yearOfEra := year - era*400
	m := month - 3
	if month <= 2 {
		m = month + 9
	}
	dayOfYear := (153*m+2)/5 + day - 1
	dayOfEra := yearOfEra*365 + yearOfEra/4 - yearOfEra/100 + dayOfYear
	posixDays := era*146097 + dayOfEra - 719468
	*out = posixDays*secondsPerDay + hours*secondsPerHour + minutes*60 + seconds
	return true
}

func utcFromPosixTime(t int64, out *TM) bool {
	if !isValidPosixTime(t) {
		return false
	}
	days := t / secondsPerDay
	leftoverSeconds := t % secondsPerDay
	if leftoverSeconds < 0 {
		days--
		leftoverSeconds += secondsPerDay
	}
	days += 719468 // Shift the epoch to March 1 of year zero.
	era := days / 146097
	if days <= 0 {
		era = (days - 146096) / 146097
	}
	dayOfEra := days - era*146097
	yearOfEra := (dayOfEra - dayOfEra/1460 + dayOfEra/36524 - dayOfEra/146096) / 365
	out.Year = int32(yearOfEra + era*400)
	dayOfYear := dayOfEra - (365*yearOfEra + yearOfEra/4 - yearOfEra/100)
	monthOfYear := (5*dayOfYear + 2) / 153
	if monthOfYear < 10 {
		out.Mon = int32(monthOfYear + 3)
	} else {
		out.Mon = int32(monthOfYear - 9)
	}
	if out.Mon <= 2 {
		out.Year++
	}
	out.MDay = int32(dayOfYear - (153*monthOfYear+2)/5 + 1)
	out.Hour = int32(leftoverSeconds / secondsPerHour)
	leftoverSeconds %= secondsPerHour
	out.Min = int32(leftoverSeconds / 60)
	out.Sec = int32(leftoverSeconds % 60)
	return true
}

func TMToPosix(tm *TM, out *int64) bool {
	return posixTimeFromUTC(int64(tm.Year)+1900, int64(tm.Mon)+1, int64(tm.MDay), int64(tm.Hour), int64(tm.Min), int64(tm.Sec), out)
}

func PosixToTM(t int64, out *TM) bool {
	var tmp TM
	if !utcFromPosixTime(t, &tmp) {
		return false
	}
	tmp.Year -= 1900
	tmp.Mon--
	*out = tmp
	return true
}

// OPENSSL_timegm has separate time_t widths. Both forms convert to
// int64 first, then assign the caller's result only after validation.
func TimeGM(tm *TM, out *int64) bool {
	var posixTime int64
	if !TMToPosix(tm, &posixTime) {
		return false
	}
	*out = posixTime
	return true
}

func TimeGM32(tm *TM, out *int32) bool {
	var posixTime int64
	if !TMToPosix(tm, &posixTime) {
		return false
	}
	if posixTime > math.MaxInt32 || posixTime < math.MinInt32 {
		return false
	}
	*out = int32(posixTime)
	return true
}

func GMTime(t int64, out *TM) *TM {
	posixTime := t
	if !PosixToTM(posixTime, out) {
		return nil
	}
	return out
}

func GMTimeAdj(tm *TM, offsetDay int32, offsetSec int64) bool {
	var posixTime int64
	if !TMToPosix(tm, &posixTime) {
		return false
	}
	posixTime += int64(offsetDay) * secondsPerDay
	if posixTime > 0 && offsetSec > math.MaxInt64-posixTime {
		return false
	}
	if posixTime < 0 && offsetSec < math.MinInt64-posixTime {
		return false
	}
	posixTime += offsetSec
	return PosixToTM(posixTime, tm)
}

func GMTimeDiff(outDays, outSecs *int32, from, to *TM) bool {
	var timeTo, timeFrom int64
	if !TMToPosix(to, &timeTo) || !TMToPosix(from, &timeFrom) {
		return false
	}
	timeDiff := timeTo - timeFrom
	dayDiff := timeDiff / secondsPerDay
	timeDiff %= secondsPerDay
	*outSecs = int32(timeDiff)
	*outDays = int32(dayDiff)
	return true
}
