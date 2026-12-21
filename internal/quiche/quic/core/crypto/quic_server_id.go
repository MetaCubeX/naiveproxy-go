// Copyright 2014 The Chromium Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license in licenses/quiche.txt.
// Go translation of quiche/quic/core/quic_server_id.cc in NaiveProxy v154.0.8037.49-5.

package crypto

import "strconv"

// ServerID uses QuicServerId's default cache key. Unlike the authority
// used for a URL, it preserves the host exactly, including any IPv6 brackets.
type ServerID struct {
	Host     string
	Port     uint16
	cacheKey string
}

func NewServerID(host string, port uint16) ServerID {
	return ServerID{Host: host, Port: port, cacheKey: host + ":" + strconv.Itoa(int(port))}
}
