// Copyright (c) 2017 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/common/platform/api/quiche_hostname_utils.cc in NaiveProxy v154.0.8037.49-5.

package common

import "github.com/metacubex/naiveproxy-go/internal/url"

// QUICHE starts with an empty StdStringCanonOutput. The string overload
// of url::CanonicalizeHostVerbose delegates to CanonicalizeSpecialHostVerbose.
func canonicalizeHost(host string, hostInfo *url.CanonHostInfo) string {
	rawHostComponent := url.Component{Len: len(host)}
	var canonHostOutput url.CanonOutput
	url.CanonicalizeSpecialHostVerbose(host, rawHostComponent, &canonHostOutput, hostInfo)
	if hostInfo.OutHost.IsNonempty() && hostInfo.Family != url.Broken {
		return string(canonHostOutput)
	}
	return ""
}

func isHostCharAlphanumeric(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9'
}

// QUICHE's copy of this check predates Chromium's per-label length checks.
func isCanonicalizedHostCompliant(host string) bool {
	if host == "" {
		return false
	}
	inComponent := false
	mostRecentComponentStartedAlphanumeric := false
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !inComponent {
			mostRecentComponentStartedAlphanumeric = isHostCharAlphanumeric(c)
			if !mostRecentComponentStartedAlphanumeric && c != '-' && c != '_' {
				return false
			}
			inComponent = true
		} else if c == '.' {
			inComponent = false
		} else if !isHostCharAlphanumeric(c) && c != '-' && c != '_' {
			return false
		}
	}
	return mostRecentComponentStartedAlphanumeric
}

// IsValidSNI applies QuicheHostnameUtils to the original server name.
func IsValidSNI(sni string) bool {
	var hostInfo url.CanonHostInfo
	canonicalizedHost := canonicalizeHost(sni, &hostInfo)
	return !hostInfo.IsIPAddress() && isCanonicalizedHostCompliant(canonicalizedHost)
}
