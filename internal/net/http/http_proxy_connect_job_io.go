// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Member destruction for net/http/http_proxy_connect_job.cc.

package http

// HttpProxyConnectJob has a default destructor. Release owned members
// in reverse declaration order on the network sequence.
func (j *httpProxyConnectJob) CloseInternal() {
	if j.quicSession != nil {
		j.quicSession.Close()
		j.quicSession = nil
	}
	if j.quicSessionRequest != nil {
		j.quicSessionRequest.Close()
		j.quicSessionRequest = nil
	}
	if j.spdyStreamRequest != nil {
		j.spdyStreamRequest.CancelRequest()
		j.spdyStreamRequest = nil
	}
	if j.transportSocket != nil {
		_ = j.transportSocket.Close()
		j.transportSocket = nil
	}
	if j.nestedConnectJob != nil {
		j.nestedConnectJob.Close()
		j.nestedConnectJob = nil
	}
}
