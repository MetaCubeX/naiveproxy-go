// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of net/http/http_auth_challenge_tokenizer.cc in NaiveProxy v154.0.8037.49-5.

package http

import (
	"github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/http/httputil"
)

type authChallengeTokenizer struct{ challenge, params, scheme string }

func tokenizeChallenge(challenge string) authChallengeTokenizer {
	t := authChallengeTokenizer{challenge: challenge}
	t.init(challenge)
	return t
}

func (t authChallengeTokenizer) paramPairs() nameValuePairsIterator {
	return newNameValuePairsIterator(t.params, ',')
}

func (t authChallengeTokenizer) base64Param() string {
	encodedLength := len(t.params)
	for encodedLength > 0 && encodedLength%4 != 0 && t.params[encodedLength-1] == '=' {
		encodedLength--
	}
	return t.params[:encodedLength]
}

func (t *authChallengeTokenizer) init(challenge string) {
	tok := base.NewStringViewTokenizer(challenge, " \t")
	if !tok.GetNext() {
		return
	}
	t.scheme = base.ToLowerASCII(tok.Token())
	t.params = httputil.TrimLWS(challenge[tok.TokenEnd:])
}
