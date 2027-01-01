package api

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/alireza0/s-ui/middleware"
	"github.com/alireza0/s-ui/service"
	"github.com/alireza0/s-ui/util/common"

	"github.com/gin-gonic/gin"
)

type APIHandler struct {
	ApiService
	apiv2 *APIv2Handler
}

func NewAPIHandler(g *gin.RouterGroup, a2 *APIv2Handler) {
	a := &APIHandler{
		apiv2: a2,
	}
	a.initRouter(g)
}

func (a *APIHandler) initRouter(g *gin.RouterGroup) {
	g.Use(func(c *gin.Context) {
		// Nothing but POST login and GET logout goes without a session. The
		// route parameters are what the handlers dispatch on; the suffix
		// test on the path that stood here also waved through every action
		// name that merely ended in "login" or "logout".
		if c.Param("postAction") != "login" && c.Param("getAction") != "logout" {
			checkLogin(c)
		}
	})
	g.POST("/:postAction", a.postHandler)
	g.GET("/:getAction", a.getHandler)
}

func (a *APIHandler) postHandler(c *gin.Context) {
	loginUser := GetLoginUser(c)
	action := c.Param("postAction")

	switch action {
	case "login":
		a.ApiService.Login(c)
	case "changePass":
		a.ApiService.ChangePass(c)
	case "save":
		a.ApiService.Save(c, loginUser)
	case "restartApp":
		a.ApiService.RestartApp(c)
	case "restartSb":
		a.ApiService.RestartSb(c)
	case "maintenance":
		a.ApiService.SetMaintenance(c)
	case "resetTraffic":
		a.ApiService.ResetTraffic(c)
	case "linkConvert":
		a.ApiService.LinkConvert(c)
	case "subConvert":
		a.ApiService.SubConvert(c)
	case "importdb":
		a.ApiService.ImportDb(c)
		// The import swapped the database under the token API's cached list;
		// the restart that would refresh it only comes a few seconds later.
		a.apiv2.ReloadTokens()
	case "addToken":
		a.ApiService.AddToken(c)
		a.apiv2.ReloadTokens()
	case "deleteToken":
		a.ApiService.DeleteToken(c)
		a.apiv2.ReloadTokens()
	case "delChanges":
		a.ApiService.DelChanges(c)
	case "closeSessions":
		a.ApiService.CloseSessions(c)
	case "update":
		a.ApiService.Upgrade(c)
	case "getCertPing":
		a.ApiService.GetCertPing(c)
	case "registerWarp":
		a.registerWarp(c)
	case "setFreeNodeMode":
		a.setFreeNodeMode(c)
	case "setInboundExit":
		a.setInboundExit(c)
	case "setClientExit":
		a.setClientExit(c)
	case "refreshVpnGate":
		a.refreshVpnGate(c)
	case "setVpnGateConfig":
		a.setVpnGateConfig(c)
	case "testVpnGate":
		// POST for the same reason as testFreeNode: it dials out.
		a.testVpnGate(c)
	case "testVpnGateNodes":
		a.testVpnGateNodes(c)
	case "setVpnGateSelection":
		a.setVpnGateSelection(c)
	case "startVpnGateProbe":
		// POST: it dials out through temporary tunnels, like testVpnGate.
		a.startVpnGateProbe(c)
	case "cancelVpnGateProbe":
		a.cancelVpnGateProbe(c)
	case "scanWarpEndpoints":
		// POST: it dials out through temporary tunnels, like testFreeNode.
		a.scanWarpEndpoints(c)
	case "setWarpEndpoint":
		a.setWarpEndpoint(c)
	case "testFreeNode":
		// POST, not GET like checkOutbound: it makes the server dial out
		// through the free node, so it gets the same SameOrigin treatment
		// as every other state-changing action instead of needing the
		// FromOwnPage exception checkOutbound carries.
		a.testFreeNode(c)
	default:
		jsonMsg(c, "failed", common.NewError("unknown action: ", action))
	}
}

func (a *APIHandler) getHandler(c *gin.Context) {
	action := c.Param("getAction")

	switch action {
	case "logout":
		a.ApiService.Logout(c)
	case "load":
		a.ApiService.LoadData(c)
	case "inbounds", "outbounds", "endpoints", "services", "tls", "clients", "config", "rules", "dnsservers", "dnsrules":
		err := a.ApiService.LoadPartialData(c, []string{action})
		if err != nil {
			jsonMsg(c, action, err)
		}
		return
	case "users":
		a.ApiService.GetUsers(c)
	case "settings":
		a.ApiService.GetSettings(c)
	case "stats":
		a.ApiService.GetStats(c)
	case "status":
		a.ApiService.GetStatus(c)
	case "onlines":
		a.ApiService.GetOnlines(c)
	case "sessions":
		a.ApiService.GetSessions(c)
	case "logs":
		a.ApiService.GetLogs(c)
	case "changes":
		a.ApiService.CheckChanges(c)
	case "keypairs":
		a.ApiService.GetKeypairs(c)
	case "checkUpdate":
		a.ApiService.CheckUpdate(c)
	case "getdb":
		a.ApiService.GetDb(c)
	case "tokens":
		a.ApiService.GetTokens(c)
	case "singbox-config":
		a.ApiService.GetSingboxConfig(c)
	case "getFreeNode":
		a.getFreeNode(c)
	case "getInboundExits":
		a.getInboundExits(c)
	case "getClientExits":
		a.getClientExits(c)
	case "getVpnGatePool":
		a.getVpnGatePool(c)
	case "getVpnGateProbe":
		a.getVpnGateProbe(c)
	case "checkOutbound":
		// SameOrigin passes this because it is a GET, yet it is no read: the
		// server connects to the address given in the query. Unchecked, any
		// page the session cookie is sent from -- a sibling subdomain, another
		// port of this host -- could point that at loopback or the LAN.
		if !middleware.FromOwnPage(c) {
			c.AbortWithStatus(http.StatusForbidden)
			return
		}
		a.ApiService.GetCheckOutbound(c)
	default:
		jsonMsg(c, "failed", common.NewError("unknown action: ", action))
	}
}

// The free-node actions are session-authenticated like every other action
// here (only login/logout are exempt, in initRouter). The service is
// stateless -- its state is the database rows, the profile store and the
// running core -- so it is constructed per call rather than embedded in
// ApiService.

func (a *APIHandler) getFreeNode(c *gin.Context) {
	status, err := (&service.FreeNodeService{}).GetFreeNodeStatus()
	jsonObj(c, status, err)
}

// registerWarp re-registers the free node's Cloudflare account. It blocks
// until the fresh profile is saved or the wait times out, and returns the
// status either way; the error says which.
func (a *APIHandler) registerWarp(c *gin.Context) {
	status, err := (&service.FreeNodeService{}).RegisterWarp()
	jsonObj(c, status, err)
}

func (a *APIHandler) setFreeNodeMode(c *gin.Context) {
	mode, err := service.ParseFreeNodeMode(c.PostForm("mode"))
	if err != nil {
		jsonObj(c, nil, err)
		return
	}
	status, err := (&service.FreeNodeService{}).SetFreeNodeMode(mode)
	jsonObj(c, status, err)
}

// The inbound-exit actions are session-authenticated like the free-node
// ones. setInboundExit is a POST because it stores the mapping and restarts
// the core; exit "" or "default" clears the mapping back to default routing.

func (a *APIHandler) getInboundExits(c *gin.Context) {
	exits, err := (&service.InboundExitService{}).GetInboundExits()
	jsonObj(c, exits, err)
}

func (a *APIHandler) setInboundExit(c *gin.Context) {
	exits, err := (&service.InboundExitService{}).SetInboundExit(c.PostForm("inbound"), c.PostForm("exit"))
	jsonObj(c, exits, err)
}

// The client-exit actions are session-authenticated like the inbound-exit
// ones. setClientExit is a POST because it stores the mapping (and any
// per-client VPN Gate endpoint) and restarts the core; form fields are
// client (the client name, also accepted as client_name) and exit --
// "" clears, direct/warp-free/exit-vpngate name an exit object, and
// vpngate:<hostname>|<ip> pins one pool node.

func (a *APIHandler) getClientExits(c *gin.Context) {
	exits, err := (&service.ClientExitService{}).GetClientExits()
	jsonObj(c, exits, err)
}

func (a *APIHandler) setClientExit(c *gin.Context) {
	client := c.PostForm("client")
	if client == "" {
		client = c.PostForm("client_name")
	}
	exits, err := (&service.ClientExitService{}).SetClientExit(client, c.PostForm("exit"))
	jsonObj(c, exits, err)
}

// The VPN Gate actions are session-authenticated like the free-node ones.
// refreshVpnGate and setVpnGateConfig fetch the public node list and may
// restart the core, so they are POSTs; the pool status is a plain read and
// never carries node configuration text.

func (a *APIHandler) getVpnGatePool(c *gin.Context) {
	status, err := (&service.VpnGateService{}).GetVpnGatePool()
	jsonObj(c, status, err)
}

func (a *APIHandler) refreshVpnGate(c *gin.Context) {
	status, err := (&service.VpnGateService{}).RefreshVpnGate(context.Background())
	jsonObj(c, status, err)
}

// parseFormBool reads a boolean form field: only "true" and "1" are
// true, so the frontend's "false" (and anything else) is false.
func parseFormBool(value string) bool {
	return value == "true" || value == "1"
}

// setVpnGateConfig stores the pool configuration and refreshes right away so
// the new selection (or the block group a disable leaves behind) takes
// effect without waiting for the scheduled refresh. Form fields: enabled,
// countries (comma-separated codes, empty for all), limit, refresh_hours,
// probe_interval_minutes (0 = scheduled probing off), auto_failover.
// Fields absent from the form keep their stored values, so an older
// frontend sending only the original fields changes nothing else.
func (a *APIHandler) setVpnGateConfig(c *gin.Context) {
	svc := &service.VpnGateService{}
	cfg, err := svc.GetVpnGateConfig()
	if err != nil {
		jsonObj(c, nil, err)
		return
	}
	if value, present := c.GetPostForm("enabled"); present {
		cfg.Enabled = parseFormBool(value)
	}
	if value, present := c.GetPostForm("countries"); present {
		cfg.Countries = nil
		for _, code := range strings.Split(value, ",") {
			if code = strings.TrimSpace(code); code != "" {
				cfg.Countries = append(cfg.Countries, code)
			}
		}
	}
	if value, present := c.GetPostForm("limit"); present {
		limit, convErr := strconv.Atoi(value)
		if convErr != nil {
			jsonObj(c, nil, common.NewError("limit must be a number"))
			return
		}
		cfg.Limit = limit
	}
	if value, present := c.GetPostForm("refresh_hours"); present {
		hours, convErr := strconv.Atoi(value)
		if convErr != nil {
			jsonObj(c, nil, common.NewError("refresh_hours must be a number"))
			return
		}
		cfg.RefreshHours = hours
	}
	if value, present := c.GetPostForm("probe_interval_minutes"); present {
		minutes, convErr := strconv.Atoi(value)
		if convErr != nil {
			jsonObj(c, nil, common.NewError("probe_interval_minutes must be a number"))
			return
		}
		cfg.ProbeIntervalMinutes = minutes
	}
	if value, present := c.GetPostForm("auto_failover"); present {
		cfg.AutoFailover = parseFormBool(value)
	}
	if _, err := svc.SetVpnGateConfig(*cfg); err != nil {
		jsonObj(c, nil, err)
		return
	}
	status, err := svc.RefreshVpnGate(context.Background())
	jsonObj(c, status, err)
}

func (a *APIHandler) testVpnGate(c *gin.Context) {
	// The request context bounds the readiness wait: a closed page
	// stops the test instead of leaving it dialling for 45s.
	test, err := (&service.VpnGateService{}).TestVpnGate(c.Request.Context())
	jsonObj(c, test, err)
}

// testVpnGateNodes tests every selected node, or the one node the
// form names (node_id/tag/hostname/ip, the pool row's identity) when
// any of those fields is present -- the row button's real dial.
func (a *APIHandler) testVpnGateNodes(c *gin.Context) {
	selector := service.VpnGateNodeSelector{
		NodeID:   c.PostForm("node_id"),
		Tag:      c.PostForm("tag"),
		Hostname: c.PostForm("hostname"),
		IP:       c.PostForm("ip"),
	}
	results, err := (&service.VpnGateService{}).TestVpnGateNodes(c.Request.Context(), selector)
	jsonObj(c, results, err)
}

// setVpnGateSelection pins the VPN Gate exit to one pool node
// (mode=manual, node_id from getVpnGatePool's nodes) or returns it to
// the ranked auto group (mode=auto).
func (a *APIHandler) setVpnGateSelection(c *gin.Context) {
	status, err := (&service.VpnGateService{}).SetVpnGateSelection(c.PostForm("mode"), c.PostForm("node_id"))
	jsonObj(c, status, err)
}

// startVpnGateProbe starts a batch probe of every node in the selected
// countries (capped whole-pool sweep when none is selected) in the
// background and returns its status; getVpnGateProbe polls progress and
// cancelVpnGateProbe stops the run. Results land in each node's health
// on getVpnGatePool. All three are session-authenticated like the other
// VPN Gate actions.
func (a *APIHandler) startVpnGateProbe(c *gin.Context) {
	// A countries field (comma-separated, empty for all) overrides the
	// probe scope for this run only -- the form's selection, saved or
	// not -- without changing the stored configuration. Absent, the
	// saved selection is probed.
	var countries []string
	if value, present := c.GetPostForm("countries"); present {
		countries = []string{}
		for _, code := range strings.Split(value, ",") {
			if code = strings.TrimSpace(code); code != "" {
				countries = append(countries, code)
			}
		}
	}
	status, err := (&service.VpnGateService{}).StartVpnGateProbe(countries)
	jsonObj(c, status, err)
}

func (a *APIHandler) getVpnGateProbe(c *gin.Context) {
	status, err := (&service.VpnGateService{}).GetVpnGateProbe()
	jsonObj(c, status, err)
}

func (a *APIHandler) cancelVpnGateProbe(c *gin.Context) {
	status, err := (&service.VpnGateService{}).CancelVpnGateProbe()
	jsonObj(c, status, err)
}

// scanWarpEndpoints probes candidate WARP endpoints for the current free
// node mode; it changes no configuration.
func (a *APIHandler) scanWarpEndpoints(c *gin.Context) {
	scan, err := (&service.FreeNodeService{}).ScanWarpEndpoints()
	jsonObj(c, scan, err)
}

// setWarpEndpoint pins warp-free to address=ip:port, or restores the
// profile default for address=auto or empty.
func (a *APIHandler) setWarpEndpoint(c *gin.Context) {
	status, err := (&service.FreeNodeService{}).SetWarpEndpoint(c.PostForm("address"))
	jsonObj(c, status, err)
}

func (a *APIHandler) testFreeNode(c *gin.Context) {
	test, err := (&service.FreeNodeService{}).TestFreeNode()
	jsonObj(c, test, err)
}
