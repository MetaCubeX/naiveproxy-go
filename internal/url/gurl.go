// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/gurl.{h,cc} in NaiveProxy v154.0.8037.49-5.

// Package url implements Chromium URL parsing and canonicalization for the proxy.
package url

// GURL keeps a canonical spec and offsets into that same string. Local
// filesystem URLs and Chromium's optional scheme cache are not used.
type GURL struct {
	spec    string
	isValid bool
	parsed  Parsed
}

func (u GURL) IsValid() bool { return u.isValid }

func (u GURL) Scheme() string    { return u.componentStringView(u.parsed.scheme) }
func (u GURL) HasUsername() bool { return u.spec != "" && u.parsed.username.IsValid() }
func (u GURL) Username() string  { return u.componentStringView(u.parsed.username) }
func (u GURL) HasPassword() bool { return u.spec != "" && u.parsed.password.IsValid() }
func (u GURL) Password() string  { return u.componentStringView(u.parsed.password) }
func (u GURL) Host() string      { return u.componentStringView(u.parsed.host) }
func (u GURL) HasPort() bool     { return u.spec != "" && u.parsed.port.IsValid() }
func (u GURL) Port() string      { return u.componentStringView(u.parsed.port) }
func (u GURL) Path() string      { return u.componentStringView(u.parsed.path) }
func (u GURL) HasQuery() bool    { return u.spec != "" && u.parsed.query.IsValid() }
func (u GURL) Query() string     { return u.componentStringView(u.parsed.query) }
func (u GURL) HasRef() bool      { return u.spec != "" && u.parsed.ref.IsValid() }

func (u *GURL) componentStringView(comp Component) string {
	if comp.IsEmpty() {
		return ""
	}
	return comp.AsViewOn(u.spec)
}

func NewGURL(input string) GURL {
	var url GURL
	url.initCanonical(input)
	return url
}

func (u *GURL) initCanonical(inputSpec string) {
	var output CanonOutput
	u.parsed = newParsedURL()
	u.isValid = doCanonicalize(inputSpec, removeWhitespace, &output, &u.parsed)
	u.spec = string(output)
}

func (u GURL) Spec() string {
	if u.isValid || u.spec == "" {
		return u.spec
	}
	return ""
}

func (u GURL) Resolve(relative string) GURL {
	if !u.isValid {
		return GURL{}
	}
	result := GURL{parsed: newParsedURL()}
	var output CanonOutput
	if !doResolveRelative(u.spec, &u.parsed, relative, &output, &result.parsed) {
		return GURL{}
	}
	result.spec = string(output)
	result.isValid = true
	return result
}

func (u GURL) ReplaceComponents(repl *Replacements) GURL {
	if !u.isValid {
		return GURL{}
	}
	result := GURL{parsed: newParsedURL()}
	var output CanonOutput
	result.isValid = doReplaceComponents(u.spec, &u.parsed, repl, &output, &result.parsed)
	result.spec = string(output)
	return result
}

func (u GURL) GetAsReferrer() GURL {
	if !u.IsValid() || !isReferrerScheme(u.parsed.scheme.maybeAsViewOn(u.spec)) {
		return GURL{}
	}
	if !u.HasRef() && !u.HasUsername() && !u.HasPassword() {
		return u
	}
	var replacements Replacements
	replacements.ClearRef()
	replacements.ClearUsername()
	replacements.ClearPassword()
	return u.ReplaceComponents(&replacements)
}

func (u GURL) GetWithEmptyPath() GURL {
	if !u.isValid || !u.IsStandard() {
		return GURL{}
	}
	other := u
	if u.parsed.path.Len == 0 {
		return other
	}
	other.parsed.query.reset()
	other.parsed.ref.reset()
	other.spec = other.spec[:other.parsed.path.Begin] + "/"
	other.parsed.path.Len = 1
	return other
}

func (u GURL) IsStandard() bool {
	return isStandard(u.parsed.scheme.maybeAsViewOn(u.spec))
}

func (u GURL) IntPort() int {
	if u.parsed.port.IsNonempty() {
		return ParsePort(u.spec, u.parsed.port)
	}
	return PortUnspecified
}

func (u GURL) EffectiveIntPort() int {
	intPort := u.IntPort()
	if intPort == PortUnspecified && u.IsStandard() {
		return DefaultPortForScheme(u.Scheme())
	}
	return intPort
}

func (u GURL) ExtractFileName() string {
	var fileComponent Component
	doExtractFileName(u.spec, u.parsed.path, &fileComponent)
	return u.componentStringView(fileComponent)
}

func (u GURL) PathForRequestPiece() string {
	if u.HasRef() {
		return substr(u.spec, u.parsed.path.Begin, u.parsed.ref.Begin-u.parsed.path.Begin-1)
	}
	pathLen := u.parsed.path.Len
	if u.HasQuery() {
		pathLen = u.parsed.query.End() - u.parsed.path.Begin
	}
	return substr(u.spec, u.parsed.path.Begin, pathLen)
}

func (u GURL) HostNoBracketsPiece() string {
	h := u.parsed.host
	if h.Len >= 2 && u.spec[h.Begin] == '[' && u.spec[h.End()-1] == ']' {
		h.Begin++
		h.Len -= 2
	}
	return u.componentStringView(h)
}
