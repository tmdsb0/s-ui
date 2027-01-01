package core

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/ntp"
)

// ExitIPURL is the echo service CheckExitIP asks for the address it sees.
// api64 answers with whichever family the connection used, as plain text.
const ExitIPURL = "https://api64.ipify.org"

type ExitIPResult struct {
	OK    bool
	IP    string
	Delay uint16 // milliseconds for the whole request, dial included
	Error string
}

// DialThroughTag dials host:port through the outbound (or endpoint)
// named tag, so a caller can test reachability along the same detour
// real traffic would take (the VPN Gate probe pre-checks a node's TCP
// remote through warp-free this way instead of dialling it directly
// from the panel process, which would leak the server's own address
// to the volunteer server and judge a different path). The caller
// owns and closes the connection; nothing is sent on it.
func (c *Core) DialThroughTag(ctx context.Context, tag, network, host string, port int, timeout time.Duration) (net.Conn, error) {
	box, err := c.running()
	if err != nil {
		return nil, err
	}
	ob, ok := box.outbound.Outbound(tag)
	if !ok {
		return nil, errors.New("outbound not found")
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	stop := context.AfterFunc(box.scope.Context(), cancel)
	defer stop()
	return ob.DialContext(ctx, network, M.ParseSocksaddrHostPortStr(host, strconv.Itoa(port)))
}

// CheckExitIP dials ExitIPURL through the outbound (or endpoint) named tag
// and reports the exit address the echo service saw. It is CheckOutbound's
// sibling: that one measures delay against a generate_204, this one proves
// where traffic through the tag actually leaves from, which is what a
// free-node operator wants to see after registering or switching mode.
//
// The dial follows common/urltest in the core: DialContext on the outbound
// itself, then an HTTP client whose transport hands back that one
// connection, with the box's root pool and NTP time for TLS.
func (c *Core) CheckExitIP(tag string) (result ExitIPResult) {
	return c.CheckExitIPTimeout(tag, checkTimeout)
}

// CheckExitIPTimeout is CheckExitIP with a caller-chosen bound, for the
// WARP endpoint scan probing many temporary tunnels.
func (c *Core) CheckExitIPTimeout(tag string, timeout time.Duration) (result ExitIPResult) {
	return c.CheckExitIPContext(context.Background(), tag, timeout)
}

// CheckExitIPContext is CheckExitIPTimeout with a caller context, so a
// test the operator abandoned (or a health probe superseded by a core
// restart) stops dialling instead of running to its timeout.
func (c *Core) CheckExitIPContext(ctx context.Context, tag string, timeout time.Duration) (result ExitIPResult) {
	box, err := c.running()
	if err != nil {
		result.Error = "core not running"
		return result
	}
	ob, ok := box.outbound.Outbound(tag)
	if !ok {
		result.Error = "outbound not found"
		return result
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// The box scope still bounds the dial: a core restart ends the
	// probe rather than leaving it dialling through a dead box.
	stop := context.AfterFunc(box.scope.Context(), cancel)
	defer stop()

	start := time.Now()
	// The first dial through a warp/masque free node may wait for the
	// endpoint's asynchronous registration to finish; checkTimeout bounds it.
	conn, err := ob.DialContext(ctx, "tcp", M.ParseSocksaddrHostPortStr("api64.ipify.org", "443"))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer conn.Close()

	client := http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return conn, nil
			},
			TLSClientConfig: &tls.Config{
				ServerName: "api64.ipify.org",
				Time:       ntp.TimeFuncFromContext(ctx),
				RootCAs:    adapter.RootPoolFromContext(ctx),
			},
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Timeout: timeout,
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ExitIPURL, nil)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	resp, err := client.Do(req)
	if err != nil {
		result.Error = err.Error()
		return result
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		result.Error = err.Error()
		return result
	}
	if resp.StatusCode != http.StatusOK {
		result.Error = "exit ip check: unexpected status " + resp.Status
		return result
	}
	ip := strings.TrimSpace(string(body))
	if _, err := netip.ParseAddr(ip); err != nil {
		result.Error = "exit ip check: unexpected response"
		return result
	}
	result.OK = true
	result.IP = ip
	result.Delay = uint16(time.Since(start) / time.Millisecond)
	return result
}
