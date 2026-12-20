// Host context binding for net/socket/connect_job.cc. The network
// sequence owns the timeout. Never race its task with a second Go timer.

package socket

import (
	"context"
	"time"

	chromium "github.com/metacubex/naiveproxy-go/internal/base"
	"github.com/metacubex/naiveproxy-go/internal/net/base"
)

// Preserve the stage deadline for the host dialer and resolver. Context
// cancellation from the caller propagates independently of the job timer.
type connectJobContext struct {
	context.Context
	deadline time.Time
}

func (c connectJobContext) Deadline() (time.Time, bool) { return c.deadline, true }

func (c connectJobContext) Err() error {
	if err := c.Context.Err(); err != context.Canceled || context.Cause(c.Context) != context.DeadlineExceeded {
		return err
	}
	return context.DeadlineExceeded
}

func (j *ConnectJob[S]) startTimer(delay time.Duration) {
	deadline := chromium.TimeTicksNow().Add(delay)
	if parent, ok := j.Context.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	ctx, cancel := context.WithCancelCause(j.Context)
	j.parent, j.cancel = j.Context, cancel
	j.Context = connectJobContext{ctx, deadline}
	j.timer.Start(j.Runner, delay, j.onTimeout)
}

func (j *ConnectJob[S]) cancelStage(rv error) {
	if j.cancel == nil {
		return
	}
	if rv == base.ERR_TIMED_OUT {
		j.cancel(context.DeadlineExceeded)
	} else {
		j.cancel(nil)
	}
	j.Context, j.parent, j.cancel = j.parent, nil, nil
}
