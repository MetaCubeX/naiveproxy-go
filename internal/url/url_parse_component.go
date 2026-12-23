// Copyright 2013 The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/third_party/mozilla/url_parse.h in NaiveProxy v154.0.8037.49-5.

package url

type ParserMode uint8

const (
	SpecialURL ParserMode = iota
	NonSpecialURL
)

// A missing component has length -1. An empty query or fragment still
// has a position in the URL and is distinct from an absent component.
type Component struct {
	Begin, Len int
}

func (c Component) End() int         { return c.Begin + c.Len }
func (c Component) IsValid() bool    { return c.Len >= 0 }
func (c Component) IsEmpty() bool    { return c.Len <= 0 }
func (c Component) IsNonempty() bool { return c.Len > 0 }

func (c *Component) reset() {
	c.Begin = 0
	c.Len = -1
}

func (c Component) AsViewOn(source string) string {
	return substr(source, c.Begin, c.Len)
}

func (c Component) maybeAsViewOn(source string) *string {
	if !c.IsValid() {
		return nil
	}
	view := substr(source, c.Begin, c.Len)
	return &view
}

// string_view::substr rejects an invalid start but limits the count to
// the remaining bytes. A missing length (-1) converts to size_t(-1).
func substr(source string, pos, count int) string {
	view := source[pos:]
	if uint(count) < uint(len(view)) {
		return view[:count]
	}
	return view
}

func makeRange(begin, end int) Component {
	return Component{begin, end - begin}
}

type componentType uint8

const (
	componentScheme componentType = iota
	componentUsername
	componentPassword
	componentHost
	componentPort
	componentPath
	componentQuery
	componentRef
)

type Parsed struct {
	scheme                    Component
	username                  Component
	password                  Component
	host                      Component
	port                      Component
	path                      Component
	query                     Component
	ref                       Component
	potentiallyDanglingMarkup bool
	hasOpaquePath             bool
	innerParsed               *Parsed
}

const (
	PortUnspecified = -1
	PortInvalid     = -2
)
