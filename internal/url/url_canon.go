// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon.h in NaiveProxy v154.0.8037.49-5.

package url

type CanonMode uint8

const (
	canonSpecialURL CanonMode = iota
	canonNonSpecialURL
	canonFileURL
)

// CanonOutputT's written length and buffer length are len and cap.
// Go's append handles growth when the input size was an underestimate.
type CanonOutput []byte

func (o *CanonOutput) pushBack(ch byte) {
	*o = append(*o, ch)
}

func (o *CanonOutput) append(s string) {
	*o = append(*o, s...)
}

func (o *CanonOutput) reserveSizeIfNeeded(estimatedSize int) {
	if estimatedSize > cap(*o) {
		dst := make(CanonOutput, len(*o), estimatedSize+8)
		copy(dst, *o)
		*o = dst
	}
}

func (o *CanonOutput) insert(pos int, s string) {
	tail := string((*o)[pos:])
	*o = (*o)[:pos]
	o.append(s)
	o.append(tail)
}

type CanonHostInfo struct {
	Family            HostFamily
	numIPv4Components int
	OutHost           Component
	address           [16]byte
}

func (info *CanonHostInfo) IsIPAddress() bool { return info.Family == IPv4 || info.Family == IPv6 }

type HostFamily int

const (
	Neutral HostFamily = iota
	Broken
	IPv4
	IPv6
)

func (info *CanonHostInfo) addressLength() int {
	if info.Family == IPv4 {
		return 4
	}
	if info.Family == IPv6 {
		return 16
	}
	return 0
}

func (info *CanonHostInfo) AddressSpan() []byte {
	return info.address[:info.addressLength()]
}

type urlComponentSource struct {
	scheme, username, password, host, port, path, query, ref *string
}

func newURLComponentSource(spec string) urlComponentSource {
	return urlComponentSource{&spec, &spec, &spec, &spec, &spec, &spec, &spec, &spec}
}

// Replacements distinguishes an unchanged component (nil source) from
// a cleared component (present source, invalid range).
type Replacements struct {
	sources    urlComponentSource
	components Parsed
}

func newReplacements(spec string, parsed Parsed) Replacements {
	return Replacements{newURLComponentSource(spec), parsed}
}

func (r *Replacements) maybeScheme() *string {
	return r.components.scheme.maybeAsViewOn(*r.sources.scheme)
}

func (r *Replacements) setUsername(s *string, comp Component) {
	r.sources.username = s
	r.components.username = comp
}

func (r *Replacements) ClearUsername() {
	r.sources.username = r.placeholder()
	r.components.username.reset()
}

func (r *Replacements) maybeUsername() *string {
	return r.components.username.maybeAsViewOn(*r.sources.username)
}

func (r *Replacements) setPassword(s *string, comp Component) {
	r.sources.password = s
	r.components.password = comp
}

func (r *Replacements) ClearPassword() {
	r.sources.password = r.placeholder()
	r.components.password.reset()
}

func (r *Replacements) maybePassword() *string {
	return r.components.password.maybeAsViewOn(*r.sources.password)
}

func (r *Replacements) setHost(s *string, comp Component) {
	r.sources.host = s
	r.components.host = comp
}

func (r *Replacements) maybeHost() *string {
	return r.components.host.maybeAsViewOn(*r.sources.host)
}

func (r *Replacements) specUntilHostOrEmpty() string {
	if r.components.host.IsValid() {
		return (*r.sources.host)[:r.components.host.End()]
	}
	return ""
}

func (r *Replacements) setPort(s *string, comp Component) {
	r.sources.port = s
	r.components.port = comp
}

func (r *Replacements) maybePort() *string {
	return r.components.port.maybeAsViewOn(*r.sources.port)
}

func (r *Replacements) setPath(s *string, comp Component) {
	r.sources.path = s
	r.components.path = comp
}

func (r *Replacements) maybePath() *string {
	return r.components.path.maybeAsViewOn(*r.sources.path)
}

func (r *Replacements) setQuery(s *string, comp Component) {
	r.sources.query = s
	r.components.query = comp
}

func (r *Replacements) maybeQuery() *string {
	return r.components.query.maybeAsViewOn(*r.sources.query)
}

func (r *Replacements) setRef(s *string, comp Component) {
	r.sources.ref = s
	r.components.ref = comp
}

func (r *Replacements) ClearRef() {
	r.sources.ref = r.placeholder()
	r.components.ref.reset()
}

func (r *Replacements) maybeRef() *string {
	return r.components.ref.maybeAsViewOn(*r.sources.ref)
}

// As in Replacements::Placeholder, all cleared components share one
// non-nil, empty source. Sources are immutable views.
var emptyCString string

func (r *Replacements) placeholder() *string {
	return &emptyCString
}
