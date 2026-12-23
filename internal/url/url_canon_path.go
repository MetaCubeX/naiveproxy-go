// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_path.cc in NaiveProxy v154.0.8037.49-5.

package url

const (
	pathPass      byte = 0
	pathSpecial   byte = 1
	pathEscapeBit byte = 2
	pathEscape         = pathSpecial | pathEscapeBit
)

var pathCharLookup = [256]byte{
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0x00
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0x10
	pathEscape, pathPass, pathEscape, pathEscape, pathPass, pathEscape, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathSpecial, pathPass, // 0x20
	pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathEscape, pathPass, pathEscape, pathEscape, // 0x30
	pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, // 0x40
	pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathEscape, pathPass, pathEscape, pathPass, // 0x50
	pathEscape, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, // 0x60
	pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathPass, pathEscape, pathEscape, pathEscape, pathPass, pathEscape, // 0x70
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0x80
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0x90
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0xa0
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0xb0
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0xc0
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0xd0
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0xe0
	pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, pathEscape, // 0xf0
}

type dotDisposition uint8

const (
	notADirectory dotDisposition = iota
	directoryCur
	directoryUp
)

func classifyAfterDot(s string) (dotDisposition, int) {
	if s == "" {
		return directoryCur, 0
	}
	if isSlashOrBackslash(s[0]) {
		return directoryCur, 1
	}
	if n := isDot(s); n > 0 {
		if len(s) == n {
			return directoryUp, n
		}
		if isSlashOrBackslash(s[n]) {
			return directoryUp, n + 1
		}
	}
	return notADirectory, 0
}

func backUpToPreviousSlash(pathBeginInOutput int, output *CanonOutput) {
	i := len(*output) - 1
	if i == pathBeginInOutput {
		return
	}
	i--
	for (*output)[i] != '/' && i > pathBeginInOutput {
		i--
	}
	*output = (*output)[:i+1]
}

func doPartialPathInternal(path *string, pathBeginInOutput int, canonMode CanonMode, output *CanonOutput) bool {
	if path == nil || *path == "" {
		return true
	}
	pathValue := *path
	for i := 0; i < len(pathValue); i++ {
		outCh := pathValue[i]
		flags := pathCharLookup[outCh]
		if flags&pathSpecial != 0 {
			if dotLen := isDot(pathValue[i:]); dotLen > 0 {
				if len(*output) > pathBeginInOutput && (*output)[len(*output)-1] == '/' {
					disposition, consumedLen := classifyAfterDot(pathValue[i+dotLen:])
					switch disposition {
					case notADirectory:
						// kPreservePercentEncodedDotInPath is enabled.
						if dotLen == 3 {
							output.pushBack('%')
							output.pushBack('2')
							output.pushBack(pathValue[i+2])
						} else {
							output.pushBack('.')
						}
						i += dotLen - 1
					case directoryCur:
						i += dotLen + consumedLen - 1
					case directoryUp:
						backUpToPreviousSlash(pathBeginInOutput, output)
						i += dotLen + consumedLen - 1
					}
				} else {
					if dotLen == 3 {
						output.pushBack('%')
						output.pushBack('2')
						output.pushBack(pathValue[i+2])
					} else {
						output.pushBack('.')
					}
					i += dotLen - 1
				}
			} else if outCh == '\\' {
				if canonMode == canonSpecialURL || canonMode == canonFileURL {
					output.pushBack('/')
				} else {
					output.pushBack(outCh)
				}
			} else if outCh == '%' {
				var unusedUnescapedValue byte
				if decodeEscaped(pathValue, &i, &unusedUnescapedValue) {
					output.pushBack('%')
					output.pushBack(pathValue[i-1])
					output.pushBack(pathValue[i])
				} else {
					output.pushBack('%')
				}
			} else if flags&pathEscapeBit != 0 {
				AppendEscapedChar(outCh, output)
			}
		} else {
			output.pushBack(outCh)
		}
	}
	return true
}

func doPath(path *string, canonMode CanonMode, output *CanonOutput, outPath *Component) bool {
	success := true
	outPath.Begin = len(*output)
	if path != nil && *path != "" {
		hasLeadingSlash := (*path)[0] == '/' || ((canonMode == canonSpecialURL || canonMode == canonFileURL) && (*path)[0] == '\\')
		if !hasLeadingSlash {
			output.pushBack('/')
		}
		success = doPartialPathInternal(path, outPath.Begin, canonMode, output)
	} else if canonMode == canonSpecialURL || canonMode == canonFileURL {
		output.pushBack('/')
	}
	outPath.Len = len(*output) - outPath.Begin
	return success
}
