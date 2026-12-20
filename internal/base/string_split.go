// Copyright 2012 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of base/strings/string_split.h in NaiveProxy v154.0.8037.49-5.

package base

type WhitespaceHandling uint8

const (
	KeepWhitespace WhitespaceHandling = iota
	TrimWhitespace
)

type SplitResult uint8

const (
	SplitWantAll SplitResult = iota
	SplitWantNonempty
)

// SplitStringPiece treats each byte in separators as a delimiter.
func SplitStringPiece(input, separators string, whitespace WhitespaceHandling, resultType SplitResult) []string {
	return splitStringT(input, separators, whitespace, resultType)
}

// SplitStringPieceUsingSubstr matches the entire delimiter.
func SplitStringPieceUsingSubstr(input, delimiter string, whitespace WhitespaceHandling, resultType SplitResult) []string {
	return splitStringUsingSubstrT(input, delimiter, whitespace, resultType)
}
