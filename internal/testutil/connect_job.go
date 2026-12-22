package testutil

import "github.com/metacubex/naiveproxy-go/internal/net/base"

// ConnectJob scripts a transport or a pool attempt on the test sequence.
type ConnectJob struct {
	Start       func() error
	OnClose     func()
	LoadState   base.LoadState
	Established bool
}

func (j *ConnectJob) ConnectInternal() error { return j.Start() }

func (j *ConnectJob) CloseInternal() {
	if j.OnClose != nil {
		j.OnClose()
	}
}

func (j *ConnectJob) GetLoadState() base.LoadState   { return j.LoadState }
func (j *ConnectJob) HasEstablishedConnection() bool { return j.Established }
