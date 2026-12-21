// Copyright The Chromium Authors
// Use of this source code is governed by a BSD-style license in LICENSE.
// Host resolver and dialer bindings for net/socket/tcp_connect_job.cc
// and net/socket/tcp_connect_job_connector.cc in NaiveProxy v154.0.8037.49-5.

package socket

import (
	"context"
	"net"
	"net/netip"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// ServiceEndpoint retains one address and the HTTPS record metadata used
// by this client. They belong to a single resolution, including on ECH retry.
type ServiceEndpoint struct {
	netip.AddrPort
	ECHConfigList []byte
}

// Network binds the host resolver and socket factory to one configured proxy.
type Network struct {
	Resolve func(context.Context) (ServiceEndpoint, error)
	Dial    DialEndpoint
}

type DialEndpoint func(context.Context, string, netip.AddrPort) (net.Conn, error)

func (network Network) ConnectTCP(ctx context.Context, state *ConnectState, runner *chromium.SingleThreadTaskRunner, done func(net.Conn, error)) (net.Conn, error) {
	job := newTCPConnectJob(ctx, network, state)
	job.Runner = runner
	job.Delegate = func(rv error) { done(job.PassSocket(), rv) }
	rv := job.Connect(job.connectInternal)
	return job.PassSocket(), rv
}

// Capture the stage context on the network sequence. Workers only run
// the host call and return its result to the owner of the state machine.
func (j *tcpConnectJob) startServiceEndpointRequest() error {
	ctx := j.Context
	go func() {
		endpoint, err := j.network.Resolve(ctx)
		j.Runner.PostTask(func() {
			if j.Delegate == nil {
				return // OnTimeout already completed the job.
			}
			j.endpoint = endpoint
			if err == base.ERR_IO_PENDING {
				err = base.ERR_UNEXPECTED
			}
			j.onServiceEndpointRequestFinished(err)
		})
	}()
	return base.ERR_IO_PENDING
}

func (c *tcpConnector) connectTransportSocket() error {
	j, ctx, address := c.parent, c.parent.Context, c.currentAddress
	go func() {
		conn, err := j.network.Dial(ctx, "tcp", address)
		if !j.Runner.PostTask(func() {
			if j.Delegate == nil {
				// The host may deliver a socket after OnTimeout.
				if conn != nil {
					base.CloseHost(j.Runner, conn, nil)
				}
				return
			}
			c.transportSocket = conn
			if err == base.ERR_IO_PENDING {
				err = base.ERR_UNEXPECTED
			}
			c.onIOComplete(err)
		}) && conn != nil {
			// The sequence has shut down. This is the dial worker.
			_ = conn.Close()
		}
	}()
	return base.ERR_IO_PENDING
}
