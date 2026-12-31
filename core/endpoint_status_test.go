package core

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// fakeEndpointStatusSource drives waitEndpointReady through scripted
// kernel states, notifying the way the real endpoint does.
type fakeEndpointStatusSource struct {
	mu      sync.Mutex
	status  adapter.OpenVPNStatus
	updated chan struct{}
}

func newFakeEndpointStatusSource(state string) *fakeEndpointStatusSource {
	return &fakeEndpointStatusSource{
		status:  adapter.OpenVPNStatus{State: state},
		updated: make(chan struct{}),
	}
}

func (f *fakeEndpointStatusSource) OpenVPNStatus() adapter.OpenVPNStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.status
}

func (f *fakeEndpointStatusSource) StatusUpdated() <-chan struct{} {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.updated
}

func (f *fakeEndpointStatusSource) set(status adapter.OpenVPNStatus) {
	f.mu.Lock()
	f.status = status
	close(f.updated)
	f.updated = make(chan struct{})
	f.mu.Unlock()
}

func TestWaitEndpointReadyWaitsForHandshake(t *testing.T) {
	source := newFakeEndpointStatusSource(adapter.OpenVPNStateConnecting)
	go func() {
		time.Sleep(50 * time.Millisecond)
		source.set(adapter.OpenVPNStatus{State: adapter.OpenVPNStateConnected})
	}()
	status, err := waitEndpointReady(context.Background(), source, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !status.Ready() {
		t.Fatalf("status = %+v, want ready", status)
	}
}

func TestWaitEndpointReadyTerminalIsImmediate(t *testing.T) {
	source := newFakeEndpointStatusSource(adapter.OpenVPNStateConnecting)
	go func() {
		time.Sleep(20 * time.Millisecond)
		source.set(adapter.OpenVPNStatus{
			State: adapter.OpenVPNStateError,
			Error: "authentication failed: terminal (auth-retry none)",
		})
	}()
	start := time.Now()
	status, err := waitEndpointReady(context.Background(), source, time.Minute)
	var terminal *EndpointTerminalError
	if !errors.As(err, &terminal) {
		t.Fatalf("err = %v, want EndpointTerminalError", err)
	}
	if terminal.Reason == "" || !status.Terminal() {
		t.Fatalf("terminal = %+v status = %+v", terminal, status)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("terminal failure was not reported immediately")
	}
}

func TestWaitEndpointReadyTimeoutAndCancel(t *testing.T) {
	source := newFakeEndpointStatusSource(adapter.OpenVPNStateConnecting)
	_, err := waitEndpointReady(context.Background(), source, 60*time.Millisecond)
	if !errors.Is(err, ErrEndpointWaitTimeout) {
		t.Fatalf("err = %v, want ErrEndpointWaitTimeout", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	_, err = waitEndpointReady(ctx, source, time.Minute)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
}

// A drop does not fire StatusUpdated in the kernel; the poll must still
// observe the reconnect that follows.
func TestWaitEndpointReadyPollsWithoutNotify(t *testing.T) {
	source := newFakeEndpointStatusSource(adapter.OpenVPNStateConnecting)
	go func() {
		time.Sleep(30 * time.Millisecond)
		source.mu.Lock()
		source.status = adapter.OpenVPNStatus{State: adapter.OpenVPNStateConnected}
		source.mu.Unlock()
	}()
	status, err := waitEndpointReady(context.Background(), source, 5*time.Second)
	if err != nil || !status.Ready() {
		t.Fatalf("status = %+v err = %v", status, err)
	}
}

func TestNotReadyLogLimiter(t *testing.T) {
	limiter := &notReadyLogLimiter{
		window:     30 * time.Second,
		lastShown:  map[string]time.Time{},
		suppressed: map[string]int{},
	}
	now := time.Now()
	if allowed, _ := limiter.allow("vpngate-jp-1", now); !allowed {
		t.Fatal("first line suppressed")
	}
	for i := 0; i < 5; i++ {
		if allowed, _ := limiter.allow("vpngate-jp-1", now.Add(time.Second)); allowed {
			t.Fatal("repeat line inside window allowed")
		}
	}
	// Another endpoint has its own budget.
	if allowed, _ := limiter.allow("vpngate-kr-1", now.Add(time.Second)); !allowed {
		t.Fatal("other endpoint suppressed by first endpoint's window")
	}
	allowed, suppressed := limiter.allow("vpngate-jp-1", now.Add(31*time.Second))
	if !allowed || suppressed != 5 {
		t.Fatalf("after window allowed=%v suppressed=%d, want true/5", allowed, suppressed)
	}
	if key := notReadyLogKey("endpoint/openvpn-client[vpngate-jp-1]",
		"connection open to example.com:443: endpoint is not ready yet"); key != "vpngate-jp-1" {
		t.Fatalf("key = %q", key)
	}
	if key := notReadyLogKey("router", "connection open to example.com:443"); key != "" {
		t.Fatalf("non-not-ready key = %q, want empty", key)
	}
}
