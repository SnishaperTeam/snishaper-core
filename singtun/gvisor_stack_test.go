//go:build with_gvisor

package singtun

import (
	"context"
	"testing"
	"time"

	tun "github.com/sagernet/sing-tun"
)

// gvisorTestTun supplies the GVisorTun capability that sing-tun requires for
// its gVisor stack. The embedded interface stands in for packet I/O, which is
// not needed to verify stack selection and construction.
type gvisorTestTun struct {
	tun.GVisorTun
	device tun.Tun
}

func (g *gvisorTestTun) Read(p []byte) (int, error) { return g.device.Read(p) }
func (g *gvisorTestTun) Write(p []byte) (int, error) {
	return g.device.Write(p)
}
func (g *gvisorTestTun) Name() (string, error) { return g.device.Name() }
func (g *gvisorTestTun) Start() error          { return g.device.Start() }
func (g *gvisorTestTun) Close() error          { return g.device.Close() }
func (g *gvisorTestTun) UpdateRouteOptions(o tun.Options) error {
	return g.device.UpdateRouteOptions(o)
}

// TestGvisorStackSelectedWithBuildTag exercises the gvisor data plane behind
// the build tag. Without this test, a tagged run only recompiles the
// dependency and executes the same tests as an untagged run.
func TestGvisorStackSelectedWithBuildTag(t *testing.T) {
	handler := NewHandler("127.0.0.1:1", nil, func(string) {})
	t.Cleanup(handler.Release)

	device := &gvisorTestTun{device: &fakeTun{closeFn: func() error { return nil }}}
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:    context.Background(),
		Tun:        device,
		TunOptions: tun.Options{MTU: 1500},
		Handler:    handler,
		UDPTimeout: time.Second,
		Logger:     &singTunLogger{logger: newBridgedLogger(nil)},
	})
	if err != nil {
		t.Fatalf("create gvisor stack: %v", err)
	}
	if stack == nil {
		t.Fatal("create gvisor stack returned a nil stack")
	}
}
