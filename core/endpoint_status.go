package core

import (
	"context"
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// OpenVPN endpoint readiness, as the extended kernel defines it
// (protocol/openvpn/client.go): DialContext fails immediately with
// "endpoint is not ready yet" unless the endpoint has started, its tunnel
// configuration was applied, and the sing-openvpn session is ready. The
// endpoint dials eagerly at core start and the sing-openvpn supervisor
// reconnects retryable failures with exponential backoff (1s doubling to
// 60s), but a terminal failure (for example AUTH_FAILED with
// auth-retry none, a certificate error, a cipher-negotiation failure)
// stops the supervisor for good: the endpoint then answers every dial
// with "endpoint is not ready yet" until it is rebuilt or the core
// restarts. Nothing in the dial path waits, so a caller that wants a
// usable tunnel -- a node test, a health probe -- must wait for
// readiness itself instead of surfacing that error to the operator.
//
// The kernel does expose the state: adapter.OpenVPNEndpoint carries
// OpenVPNStatus (connecting / auth-pending / connected / error, with the
// terminal error text) and a StatusUpdated channel. The channel fires on
// tunnel configuration, on a pending auth challenge and on a terminal
// error, but not when a session drops, so waiting polls the status as
// well as listening on the channel.

// EndpointStatus is one endpoint's readiness as the panel reports it.
// State is the kernel's word: "connecting", "auth-pending", "connected"
// or "error". Found is false when no endpoint holds the tag in the
// running core (including when the core is stopped); IsOpenVPN is false
// for an endpoint of another type, which has no readiness to wait for.
type EndpointStatus struct {
	Found     bool
	IsOpenVPN bool
	State     string
	Error     string
}

// Ready reports whether dials through the endpoint can succeed now.
func (s EndpointStatus) Ready() bool {
	return s.Found && s.IsOpenVPN && s.State == adapter.OpenVPNStateConnected
}

// Terminal reports whether the endpoint will never become ready on its
// own and must be rebuilt: the supervisor stopped on a terminal error.
func (s EndpointStatus) Terminal() bool {
	return s.Found && s.IsOpenVPN && s.State == adapter.OpenVPNStateError
}

// endpointStatusSource is the slice of an OpenVPN endpoint the waiter
// needs, so tests can drive the wait with a fake instead of a tunnel.
type endpointStatusSource interface {
	OpenVPNStatus() adapter.OpenVPNStatus
	StatusUpdated() <-chan struct{}
}

// OpenVPNEndpointStatus reads the readiness of the endpoint named tag.
func (c *Core) OpenVPNEndpointStatus(tag string) EndpointStatus {
	box, err := c.running()
	if err != nil {
		return EndpointStatus{}
	}
	endpoint, found := box.endpoint.Get(tag)
	if !found {
		return EndpointStatus{}
	}
	openVPN, isOpenVPN := endpoint.(adapter.OpenVPNEndpoint)
	if !isOpenVPN {
		return EndpointStatus{Found: true}
	}
	status := openVPN.OpenVPNStatus()
	return EndpointStatus{
		Found:     true,
		IsOpenVPN: true,
		State:     status.State,
		Error:     status.Error,
	}
}

// ErrEndpointWaitTimeout is returned by WaitEndpointReady when the
// endpoint is still connecting at the deadline. It is distinct from a
// terminal failure: the supervisor is still retrying and the endpoint
// may come up after the caller stopped waiting.
var ErrEndpointWaitTimeout = errors.New("endpoint still connecting at wait deadline")

// EndpointTerminalError is returned by WaitEndpointReady when the
// endpoint's supervisor stopped on a terminal error; Reason is the
// kernel's error text (authentication failure, certificate error, ...).
type EndpointTerminalError struct {
	Reason string
}

func (e *EndpointTerminalError) Error() string {
	if e.Reason == "" {
		return "endpoint failed terminally"
	}
	return e.Reason
}

// WaitEndpointReady blocks until the OpenVPN endpoint named tag reports
// connected, fails terminally, the context ends, or timeout passes
// (timeout <= 0 waits for the context only). A tag with no OpenVPN
// endpoint behind it -- missing, another endpoint type, core stopped --
// returns at once with that status and no error: there is nothing to
// wait for, and the caller's dial will say what is wrong. The returned
// status is the last one read.
func (c *Core) WaitEndpointReady(ctx context.Context, tag string, timeout time.Duration) (EndpointStatus, error) {
	box, err := c.running()
	if err != nil {
		return EndpointStatus{}, nil
	}
	endpoint, found := box.endpoint.Get(tag)
	if !found {
		return EndpointStatus{}, nil
	}
	openVPN, isOpenVPN := endpoint.(adapter.OpenVPNEndpoint)
	if !isOpenVPN {
		return EndpointStatus{Found: true}, nil
	}
	return waitEndpointReady(ctx, openVPN, timeout)
}

// endpointWaitPoll bounds how long a drop or a reconnect can go unseen:
// StatusUpdated does not fire when a session drops, so the waiter also
// re-reads the status on this cadence.
const endpointWaitPoll = 250 * time.Millisecond

func waitEndpointReady(ctx context.Context, source endpointStatusSource, timeout time.Duration) (EndpointStatus, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	for {
		// Grab the update channel before reading the status, so a
		// transition between the two cannot be missed: the channel
		// read here is the one the next notify closes.
		updated := source.StatusUpdated()
		kernelStatus := source.OpenVPNStatus()
		status := EndpointStatus{
			Found:     true,
			IsOpenVPN: true,
			State:     kernelStatus.State,
			Error:     kernelStatus.Error,
		}
		switch {
		case status.Ready():
			return status, nil
		case status.Terminal():
			return status, &EndpointTerminalError{Reason: status.Error}
		}
		timer := time.NewTimer(endpointWaitPoll)
		select {
		case <-ctx.Done():
			timer.Stop()
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return status, ErrEndpointWaitTimeout
			}
			return status, ctx.Err()
		case <-updated:
			timer.Stop()
		case <-timer.C:
		}
	}
}
