/* Based on nsURLParsers.cc from Mozilla
 * -------------------------------------
 * The contents of this file are subject to the Mozilla Public License Version
 * 1.1 (the "License"); you may not use this file except in compliance with
 * the License. You may obtain a copy of the License at
 * http://www.mozilla.org/MPL/
 *
 * Software distributed under the License is distributed on an "AS IS" basis,
 * WITHOUT WARRANTY OF ANY KIND, either express or implied. See the License
 * for the specific language governing rights and limitations under the
 * License.
 *
 * The Original Code is mozilla.org code.
 *
 * The Initial Developer of the Original Code is
 * Netscape Communications Corporation.
 * Portions created by the Initial Developer are Copyright (C) 1998
 * the Initial Developer. All Rights Reserved.
 *
 * Contributor(s):
 *   Darin Fisher (original author)
 *
 * Alternatively, the contents of this file may be used under the terms of
 * either the GNU General Public License Version 2 or later (the "GPL"), or
 * the GNU Lesser General Public License Version 2.1 or later (the "LGPL"),
 * in which case the provisions of the GPL or the LGPL are applicable instead
 * of those above. If you wish to allow use of your version of this file only
 * under the terms of either the GPL or the LGPL, and not to allow others to
 * use your version of this file under the terms of the MPL, indicate your
 * decision by deleting the provisions above and replace them with the notice
 * and other provisions required by the GPL or the LGPL. If you do not delete
 * the provisions above, a recipient may use your version of this file under
 * the terms of any one of the MPL, the GPL or the LGPL.
 *
 * ***** END LICENSE BLOCK ***** */

// Go translation of url/third_party/mozilla/url_parse.cc in NaiveProxy v154.0.8037.49-5.

package url

import (
	"strconv"
	"strings"
)

func isPortDigit(ch byte) bool { return ch >= '0' && ch <= '9' }

func findNextAuthorityTerminator(spec string, startOffset int, parserMode ParserMode) int {
	for i := startOffset; i < len(spec); i++ {
		if isAuthorityTerminator(spec[i], parserMode) {
			return i
		}
	}
	return len(spec)
}

func parseUserInfo(spec string, user Component, username, password *Component) {
	colonOffset := 0
	for colonOffset < user.Len && spec[user.Begin+colonOffset] != ':' {
		colonOffset++
	}
	if colonOffset < user.Len {
		*username = Component{user.Begin, colonOffset}
		*password = makeRange(user.Begin+colonOffset+1, user.Begin+user.Len)
	} else {
		*username = user
		password.reset()
	}
}

func parseServerInfo(spec string, serverInfo Component, hostname, portNum *Component) {
	if serverInfo.Len == 0 {
		hostname.reset()
		portNum.reset()
		return
	}
	ipv6Terminator := -1
	if spec[serverInfo.Begin] == '[' {
		ipv6Terminator = serverInfo.End()
	}
	colon := -1
	for i := serverInfo.Begin; i < serverInfo.End(); i++ {
		switch spec[i] {
		case ']':
			ipv6Terminator = i
		case ':':
			colon = i
		}
	}
	if colon > ipv6Terminator {
		*hostname = makeRange(serverInfo.Begin, colon)
		if hostname.Len == 0 {
			hostname.reset()
		}
		*portNum = makeRange(colon+1, serverInfo.End())
	} else {
		*hostname = serverInfo
		portNum.reset()
	}
}

func doParseAuthority(spec string, auth Component, parserMode ParserMode, username, password, hostname, portNum *Component) {
	if auth.Len == 0 {
		username.reset()
		password.reset()
		if parserMode == SpecialURL {
			hostname.reset()
		} else {
			*hostname = Component{auth.Begin, 0}
		}
		portNum.reset()
		return
	}
	i := auth.Begin + auth.Len - 1
	for i > auth.Begin && spec[i] != '@' {
		i--
	}
	if spec[i] == '@' {
		parseUserInfo(spec, Component{auth.Begin, i - auth.Begin}, username, password)
		parseServerInfo(spec, makeRange(i+1, auth.Begin+auth.Len), hostname, portNum)
	} else {
		username.reset()
		password.reset()
		parseServerInfo(spec, auth, hostname, portNum)
	}
}

func findQueryAndRefParts(spec string, path Component) (querySeparator, refSeparator int) {
	pathBegin, pathEnd := path.Begin, path.End()
	refSeparator = strings.IndexByte(spec[pathBegin:pathEnd], '#')
	lenBeforeFragment := pathEnd
	if refSeparator >= 0 {
		refSeparator += pathBegin
		lenBeforeFragment = refSeparator
	}
	querySeparator = strings.IndexByte(spec[pathBegin:lenBeforeFragment], '?')
	if querySeparator >= 0 {
		querySeparator += pathBegin
	}
	return querySeparator, refSeparator
}

func parsePath(spec string, path Component, filePath, query, ref *Component) {
	querySeparator, refSeparator := findQueryAndRefParts(spec, path)
	var fileEnd, queryEnd int
	pathEnd := path.End()
	if refSeparator >= 0 {
		fileEnd, queryEnd = refSeparator, refSeparator
		*ref = makeRange(refSeparator+1, pathEnd)
	} else {
		fileEnd, queryEnd = pathEnd, pathEnd
		ref.reset()
	}
	if querySeparator >= 0 {
		fileEnd = querySeparator
		*query = makeRange(querySeparator+1, queryEnd)
	} else {
		query.reset()
	}
	pathBegin := path.Begin
	if fileEnd != pathBegin {
		*filePath = makeRange(pathBegin, fileEnd)
	} else {
		filePath.reset()
	}
}

func doExtractScheme(url string, scheme *Component) bool {
	begin := 0
	for begin < len(url) && shouldTrimFromURL(url[begin]) {
		begin++
	}
	if begin == len(url) {
		return false
	}
	for i := begin; i < len(url); i++ {
		if url[i] == ':' {
			*scheme = makeRange(begin, i)
			return true
		}
	}
	return false
}

func doParseAfterSpecialScheme(spec string, afterScheme int, parsed *Parsed) {
	numSlashes := countConsecutiveSlashesOrBackslashes(spec, afterScheme)
	afterSlashes := afterScheme + numSlashes
	endAuth := findNextAuthorityTerminator(spec, afterSlashes, SpecialURL)
	if afterSlashes > endAuth {
		afterSlashes = endAuth
	}
	authority := makeRange(afterSlashes, endAuth)
	fullPath := makeRange(endAuth, len(spec))
	doParseAuthority(spec, authority, SpecialURL, &parsed.username, &parsed.password, &parsed.host, &parsed.port)
	parsePath(spec, fullPath, &parsed.path, &parsed.query, &parsed.ref)
}

func doParseStandardURL(url string) Parsed {
	begin, urlLen := trimURL(url)
	url = url[:urlLen]
	var afterScheme int
	parsed := newParsedURL()
	if doExtractScheme(url, &parsed.scheme) {
		afterScheme = parsed.scheme.End() + 1
	} else {
		parsed.scheme.reset()
		afterScheme = begin
	}
	doParseAfterSpecialScheme(url, afterScheme, &parsed)
	return parsed
}

func doParseAfterNonSpecialScheme(spec string, afterScheme int, parsed *Parsed) {
	numSlashes := countConsecutiveSlashes(spec, afterScheme)
	specLen := len(spec)
	if numSlashes >= 2 {
		parsed.hasOpaquePath = false
		afterSlashes := afterScheme + 2
		endAuth := findNextAuthorityTerminator(spec, afterSlashes, NonSpecialURL)
		authority := makeRange(afterSlashes, endAuth)
		doParseAuthority(spec, authority, NonSpecialURL, &parsed.username, &parsed.password, &parsed.host, &parsed.port)
		fullPath := makeRange(endAuth, specLen)
		parsePath(spec, fullPath, &parsed.path, &parsed.query, &parsed.ref)
		return
	}
	if numSlashes == 1 {
		parsed.hasOpaquePath = false
	} else {
		parsed.hasOpaquePath = true
	}
	parsed.username.reset()
	parsed.password.reset()
	parsed.host.reset()
	parsed.port.reset()
	parsePath(spec, makeRange(afterScheme, specLen), &parsed.path, &parsed.query, &parsed.ref)
}

func doParseNonSpecialURL(url string) Parsed {
	_, urlLen := trimURL(url)
	url = url[:urlLen]
	var afterScheme int
	parsed := newParsedURL()
	if doExtractScheme(url, &parsed.scheme) {
		afterScheme = parsed.scheme.End() + 1
	} else {
		parsed.scheme.reset()
		afterScheme = 0
	}
	doParseAfterNonSpecialScheme(url, afterScheme, &parsed)
	return parsed
}

func doParseFileSystemURL(url string) Parsed {
	begin, urlLen := trimURL(url)
	if begin == urlLen {
		return newParsedURL()
	}
	var innerStart int
	parsed := newParsedURL()
	if doExtractScheme(url[begin:urlLen], &parsed.scheme) {
		parsed.scheme.Begin += begin
		schemeEnd := parsed.scheme.End()
		if schemeEnd == urlLen-1 {
			return parsed
		}
		innerStart = schemeEnd + 1
	} else {
		return parsed
	}
	var innerScheme Component
	innerURL := url[innerStart:urlLen]
	if doExtractScheme(innerURL, &innerScheme) {
		innerScheme.Begin += innerStart
		if innerScheme.End() == urlLen-1 {
			return parsed
		}
	} else {
		return parsed
	}
	var innerParsed Parsed
	if doCompareSchemeComponent(url, innerScheme, "file") {
		innerParsed = doParseFileURL(innerURL)
	} else if doCompareSchemeComponent(url, innerScheme, "filesystem") {
		return parsed
	} else if isStandard(innerScheme.maybeAsViewOn(url)) {
		innerParsed = doParseStandardURL(innerURL)
	} else {
		return parsed
	}
	innerParsed.scheme.Begin += innerStart
	innerParsed.username.Begin += innerStart
	innerParsed.password.Begin += innerStart
	innerParsed.host.Begin += innerStart
	innerParsed.port.Begin += innerStart
	innerParsed.query.Begin += innerStart
	innerParsed.ref.Begin += innerStart
	innerParsed.path.Begin += innerStart

	parsed.query = innerParsed.query
	innerParsed.query.reset()
	parsed.ref = innerParsed.ref
	innerParsed.ref.reset()
	parsed.innerParsed = &innerParsed
	if !innerParsed.scheme.IsValid() || !innerParsed.path.IsValid() || innerParsed.innerParsed != nil {
		return parsed
	}
	if !isSlashOrBackslash(url[innerParsed.path.Begin]) {
		return parsed
	}
	innerPathEnd := innerParsed.path.Begin + 1
	for innerPathEnd < urlLen && !isSlashOrBackslash(url[innerPathEnd]) {
		innerPathEnd++
	}
	parsed.path.Begin = innerPathEnd
	newInnerPathLength := innerPathEnd - innerParsed.path.Begin
	parsed.path.Len = innerParsed.path.Len - newInnerPathLength
	parsed.innerParsed.path.Len = newInnerPathLength
	return parsed
}

func doParsePathURL(url string) Parsed {
	schemeBegin, urlLen := trimURL(url)
	if schemeBegin == urlLen {
		return newParsedURL()
	}
	var pathBegin int
	parsed := newParsedURL()
	if doExtractScheme(url[schemeBegin:urlLen], &parsed.scheme) {
		parsed.scheme.Begin += schemeBegin
		pathBegin = parsed.scheme.End() + 1
	} else {
		parsed.scheme.reset()
		pathBegin = schemeBegin
	}
	if pathBegin == urlLen {
		return parsed
	}
	parsePath(url, makeRange(pathBegin, urlLen), &parsed.path, &parsed.query, &parsed.ref)
	return parsed
}

func ParsePort(spec string, component Component) int {
	const maxDigits = 5
	if component.IsEmpty() {
		return PortUnspecified
	}
	digitsComp := Component{component.End(), 0}
	for i := 0; i < component.Len; i++ {
		if spec[component.Begin+i] != '0' {
			digitsComp = makeRange(component.Begin+i, component.End())
			break
		}
	}
	if digitsComp.Len == 0 {
		return 0
	}
	if digitsComp.Len > maxDigits {
		return PortInvalid
	}
	var digits [maxDigits]byte
	for i := 0; i < digitsComp.Len; i++ {
		ch := spec[digitsComp.Begin+i]
		if !isPortDigit(ch) {
			return PortInvalid
		}
		digits[i] = ch
	}
	port, _ := strconv.Atoi(string(digits[:digitsComp.Len]))
	if port > 65535 {
		return PortInvalid
	}
	return port
}

func doExtractFileName(spec string, path Component, fileName *Component) {
	if path.IsEmpty() {
		fileName.reset()
		return
	}
	fileEnd := path.End()
	for i := path.End() - 1; i >= path.Begin; i-- {
		if spec[i] == ';' {
			fileEnd = i
		} else if isSlashOrBackslash(spec[i]) {
			*fileName = makeRange(i+1, fileEnd)
			return
		}
	}
	*fileName = makeRange(path.Begin, fileEnd)
}

// Parsed's default constructor invokes Component() for each member.
func newParsedURL() Parsed {
	var p Parsed
	p.scheme.reset()
	p.username.reset()
	p.password.reset()
	p.host.reset()
	p.port.reset()
	p.path.reset()
	p.query.reset()
	p.ref.reset()
	return p
}

func (p *Parsed) length() int {
	if p.ref.IsValid() {
		return p.ref.End()
	}
	return p.countCharactersBefore(componentRef, false)
}

func (p *Parsed) countCharactersBefore(kind componentType, includeDelimiter bool) int {
	if kind == componentScheme {
		return p.scheme.Begin
	}
	cur := 0
	if p.scheme.IsValid() {
		cur = p.scheme.End() + 1
	}
	if p.username.IsValid() {
		if kind <= componentUsername {
			return p.username.Begin
		}
		cur = p.username.End() + 1
	}
	if p.password.IsValid() {
		if kind <= componentPassword {
			return p.password.Begin
		}
		cur = p.password.End() + 1
	}
	if p.host.IsValid() {
		if kind <= componentHost {
			return p.host.Begin
		}
		cur = p.host.End()
	}
	if p.port.IsValid() {
		if kind < componentPort || kind == componentPort && includeDelimiter {
			return p.port.Begin - 1
		}
		if kind == componentPort {
			return p.port.Begin
		}
		cur = p.port.End()
	}
	if p.path.IsValid() {
		if kind <= componentPath {
			return p.path.Begin
		}
		cur = p.path.End()
	}
	if p.query.IsValid() {
		if kind < componentQuery || kind == componentQuery && includeDelimiter {
			return p.query.Begin - 1
		}
		if kind == componentQuery {
			return p.query.Begin
		}
		cur = p.query.End()
	}
	if p.ref.IsValid() {
		if kind == componentRef && !includeDelimiter {
			return p.ref.Begin
		}
		return p.ref.Begin - 1
	}
	return cur
}

func isAuthorityTerminator(ch byte, parserMode ParserMode) bool {
	if parserMode == SpecialURL {
		return isSlashOrBackslash(ch) || ch == '?' || ch == '#'
	}
	return ch == '/' || ch == '?' || ch == '#'
}

func ParseAuthority(spec string, auth Component, parserMode ParserMode, username, password, hostname, portNum *Component) {
	doParseAuthority(spec, auth, parserMode, username, password, hostname, portNum)
}
