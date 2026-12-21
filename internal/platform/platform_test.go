package platform

import (
	"context"
	"net"
	"runtime"
	"testing"
	"time"
)

func TestNewCollectorMatchesGOOS(t *testing.T) {
	c := New()
	if c == nil {
		t.Fatal("New() returned nil")
	}
	switch runtime.GOOS {
	case "darwin":
		if c.Name() != "darwin" {
			t.Fatalf("collector name = %q, want darwin", c.Name())
		}
	case "linux":
		if c.Name() != "linux" {
			t.Fatalf("collector name = %q, want linux", c.Name())
		}
	default:
		if c.Name() != "unsupported" {
			t.Fatalf("collector name = %q, want unsupported", c.Name())
		}
	}
}

func TestCollectorIsReadOnlyAndBounded(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("collector behaviour is only implemented for darwin and linux")
	}
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Every call must return (possibly empty) rather than hang or panic.
	if _, err := c.DNSConfig(ctx); err != nil {
		t.Logf("DNSConfig: %v", err)
	}
	if _, err := c.SystemProxy(ctx); err != nil {
		t.Logf("SystemProxy: %v", err)
	}
	ifaces, err := c.Interfaces(ctx)
	if err != nil {
		t.Logf("Interfaces: %v", err)
	} else if len(ifaces) == 0 {
		t.Fatal("a live host must report at least one interface")
	}
	if _, err := c.RouteTable(ctx); err != nil {
		t.Logf("RouteTable: %v", err)
	}
	if _, err := c.Agents(ctx); err != nil {
		t.Logf("Agents: %v", err)
	}
	if _, err := c.Listeners(ctx); err != nil {
		t.Logf("Listeners: %v", err)
	}
	if _, err := c.RouteTo(ctx, net.ParseIP("127.0.0.1")); err != nil {
		t.Logf("RouteTo: %v", err)
	}
	if _, err := c.PIDsByName(ctx, "definitely-not-a-real-process-name"); err != nil {
		t.Logf("PIDsByName: %v", err)
	}
	_ = c.NetworkServices(ctx)
}

func TestRouteToLoopback(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("collector behaviour is only implemented for darwin and linux")
	}
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	rt, err := c.RouteTo(ctx, net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Skipf("route lookup unavailable: %v", err)
	}
	if rt.Interface == "" {
		t.Fatalf("loopback route must name an interface, got %+v", rt)
	}
}

func TestProcessSocketsRejectsOwnPIDGracefully(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "linux" {
		t.Skip("collector behaviour is only implemented for darwin and linux")
	}
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// PID 1 usually belongs to root; the call must either work or return an
	// explicit error, never silently return another process's sockets.
	socks, err := c.ProcessSockets(ctx, 1)
	if err != nil {
		t.Logf("ProcessSockets(1): %v", err)
		return
	}
	for _, s := range socks {
		if s.PID != 1 {
			t.Fatalf("ProcessSockets(1) returned a socket owned by pid %d", s.PID)
		}
	}
}

func TestEBPFStubIsNotAvailable(t *testing.T) {
	e := NewEBPF()
	if e == nil {
		t.Fatal("NewEBPF() returned nil")
	}
	if e.Available() {
		t.Fatal("the v0.1 eBPF stub must report unavailable")
	}
	if err := e.Attach(context.Background()); err != ErrEBPFNotImplemented {
		t.Fatalf("Attach err = %v, want ErrEBPFNotImplemented", err)
	}
	if _, err := e.Flows(context.Background(), 1); err != ErrEBPFNotImplemented {
		t.Fatalf("Flows err = %v, want ErrEBPFNotImplemented", err)
	}
	if err := e.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}

func TestCmdErrorMessage(t *testing.T) {
	e := &CmdError{Cmd: "route -n get 1.1.1.1", Stderr: "route: not in table\nextra", Err: context.DeadlineExceeded}
	msg := e.Error()
	if msg == "" {
		t.Fatal("Error() must not be empty")
	}
	if want := "route: not in table"; !contains(msg, want) {
		t.Fatalf("Error() = %q, want it to contain %q", msg, want)
	}
	if contains(msg, "extra") {
		t.Fatalf("only the first stderr line should be shown: %q", msg)
	}
	if e.Unwrap() == nil {
		t.Fatal("Unwrap must expose the cause")
	}
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestUnsupportedCollectorSystemResolve(t *testing.T) {
	if runtime.GOOS == "darwin" || runtime.GOOS == "linux" {
		t.Skip("only meaningful on the unsupported stub")
	}
	c := New()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := c.SystemResolve(ctx, "localhost")
	if err != nil {
		t.Fatalf("SystemResolve: %v", err)
	}
	if len(ips) == 0 {
		t.Fatal("localhost must resolve")
	}
}
