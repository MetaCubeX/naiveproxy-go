// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Go translation of url/url_canon_query.cc in NaiveProxy v154.0.8037.49-5.

package url

// GURL supplies no CharsetConverter.
func doConvertToQueryEncoding(input string, output *CanonOutput) {
	doAppendStringOfType(input, charQuery, output)
}

func doCanonicalizeQuery(input *string, output *CanonOutput, outQuery *Component) {
	if input == nil {
		outQuery.reset()
		return
	}
	inputValue := *input
	output.pushBack('?')
	outQuery.Begin = len(*output)
	doConvertToQueryEncoding(inputValue, output)
	outQuery.Len = len(*output) - outQuery.Begin
}
