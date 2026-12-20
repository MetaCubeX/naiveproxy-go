// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/base/auth.{h,cc} in NaiveProxy v154.0.8037.49-5.

package base

import (
	"github.com/metacubex/naiveproxy-go/internal/url"
)

type AuthChallengeInfo struct {
	IsProxy    bool
	Challenger url.SchemeHostPort
	Scheme     string
	Realm      string
	Challenge  string
	Path       string
}

func (a AuthChallengeInfo) MatchesExceptPath(other AuthChallengeInfo) bool {
	return a.IsProxy == other.IsProxy && a.Challenger == other.Challenger &&
		a.Scheme == other.Scheme && a.Realm == other.Realm && a.Challenge == other.Challenge
}

// Username and Password return the stored UTF-16 code units as read-only views.
type AuthCredentials struct {
	username []uint16
	password []uint16
}

func NewAuthCredentials(username, password []uint16) AuthCredentials {
	return AuthCredentials{username: append([]uint16(nil), username...), password: append([]uint16(nil), password...)}
}

func (a *AuthCredentials) Set(username, password []uint16) {
	a.username = append([]uint16(nil), username...)
	a.password = append([]uint16(nil), password...)
}

func (a AuthCredentials) Equals(other AuthCredentials) bool {
	return equalUTF16(a.username, other.username) && equalUTF16(a.password, other.password)
}

func (a AuthCredentials) Empty() bool        { return len(a.username) == 0 && len(a.password) == 0 }
func (a AuthCredentials) Username() []uint16 { return a.username }
func (a AuthCredentials) Password() []uint16 { return a.password }

func equalUTF16(a, b []uint16) bool {
	if len(a) != len(b) {
		return false
	}
	for i, c := range a {
		if b[i] != c {
			return false
		}
	}
	return true
}
