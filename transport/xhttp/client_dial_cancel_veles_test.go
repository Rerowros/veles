package xhttp

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/common/contextutils"

	"github.com/metacubex/http"
)

type failingRoundTripper struct{}

func (failingRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("dial failed")
}

// registrationCountingContext counts children that context.WithCancel and
// friends register on it (via the AfterFunc hook, Go 1.21+; older Go never
// calls it and the count stays 0) and have not released. Its
// own Done channel keeps the context package from attaching children to the
// embedded cancelCtx directly.
type registrationCountingContext struct {
	context.Context
	done   chan struct{}
	active atomic.Int64
}

func (c *registrationCountingContext) Done() <-chan struct{} { return c.done }

func (c *registrationCountingContext) AfterFunc(f func()) func() bool {
	c.active.Add(1)
	stop := contextutils.AfterFunc(c.Context, f)
	var once sync.Once
	return func() bool {
		stopped := stop()
		once.Do(func() { c.active.Add(-1) })
		return stopped
	}
}

// A3: a packet-up dial that fails before the download connects must not
// leave its upload writer's cancel context attached to the client context
// until Client.Close.
func TestVelesDialPacketUpFailureReleasesWriterContext(t *testing.T) {
	cfg := &Config{Host: "example.com", Path: "/xhttp", Mode: "packet-up"}
	client, err := NewClient(cfg, func() http.RoundTripper { return failingRoundTripper{} }, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	counting := &registrationCountingContext{Context: client.ctx, done: make(chan struct{})}
	client.ctx = counting

	const dials = 50
	for i := 0; i < dials; i++ {
		if _, err := client.DialPacketUp(context.Background()); err == nil {
			t.Fatal("dial over a failing transport succeeded")
		}
	}
	if active := counting.active.Load(); active != 0 {
		t.Fatalf("%d contexts still attached to the client after %d failed dials", active, dials)
	}
}
