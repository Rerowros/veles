package listener

import (
	"errors"
	"testing"

	C "github.com/metacubex/mihomo/constant"
)

type revertConfig struct{ name, port string }

func (c revertConfig) Name() string                 { return c.name }
func (c revertConfig) Equal(o C.InboundConfig) bool { return o == C.InboundConfig(c) }

type revertListener struct {
	cfg     revertConfig
	err     error
	listens int
}

func (f *revertListener) Name() string            { return f.cfg.name }
func (f *revertListener) Listen(C.Tunnel) error   { f.listens++; return f.err }
func (f *revertListener) Close() error            { return nil }
func (f *revertListener) Address() string         { return "" }
func (f *revertListener) RawAddress() string      { return "" }
func (f *revertListener) Config() C.InboundConfig { return f.cfg }

func TestPatchInboundListenersRevertAfterFailure(t *testing.T) {
	t.Cleanup(func() { PatchInboundListeners(map[string]C.InboundListener{}, nil, true) })
	patch := func(l *revertListener) {
		PatchInboundListeners(map[string]C.InboundListener{"in": l}, nil, true)
	}
	good := revertConfig{"in", "443"}
	patch(&revertListener{cfg: good})
	patch(&revertListener{cfg: revertConfig{"in", "80"}, err: errors.New("address in use")})

	back := &revertListener{cfg: good}
	patch(back)
	if back.listens != 1 {
		t.Fatalf("listener was not started again after the config was reverted: %d Listen calls", back.listens)
	}
}
