// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Host resolver and dialer bindings for net/socket/tcp_connect_job.cc
// and net/socket/tcp_connect_job_connector.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// TransportConnectJob::Factory::CreateJob selects TcpConnectJob with
// HappyEyeballsV2 enabled in the pinned client.
func (network Network) NewTCPConnectJob(ctx context.Context, runner *chromium.SingleThreadTaskRunner) *ConnectJob {
	return &newTCPConnectJob(ctx, network, runner).ConnectJob
}

// Pool removal destroys the job immediately. Join an active resolver or
// dialer at client shutdown, off the network sequence. A timeout has already
// detached its delegate and must not wait for an unresponsive host.
func (j *tcpConnectJob) CloseInternal() {
	if j.Delegate != nil {
		j.Runner.RunBlocking(j.hostCalls.Wait)
	}
}

// Capture the stage context on the network sequence. Workers only run
// the host call and return its result to the owner of the state machine.
func (j *tcpConnectJob) startServiceEndpointRequest() error {
	ctx := j.Context
	j.hostCalls.Add(1)
	go func() {
		defer j.hostCalls.Done()
		endpoint, err := j.network.ResolveHost(ctx)
		j.Runner.PostTask(func() {
			if j.Delegate == nil {
				return // The job has timed out or been removed.
			}
			j.endpoint = endpoint
			j.onServiceEndpointRequestFinished(err)
		})
	}()
	return base.ERR_IO_PENDING
}

func (c *tcpConnector) connectTransportSocket() error {
	j, ctx, address := c.parent, c.parent.Context, c.currentAddress
	j.hostCalls.Add(1)
	go func() {
		defer j.hostCalls.Done()
		conn, err := j.network.DialEndpoint(ctx, "tcp", address)
		if !j.Runner.PostTask(func() {
			if j.Delegate == nil {
				// A socket can arrive after cancellation or timeout.
				if conn != nil {
					base.CloseHost(j.Runner, conn, nil)
				}
				return
			}
			c.transportSocket = conn
			c.onIOComplete(err)
		}) && conn != nil {
			// The sequence has shut down. This is the dial worker.
			_ = conn.Close()
		}
	}()
	return base.ERR_IO_PENDING
}
