package api

import (
	"net/http"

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

func (a *APIHandler) testFreeNode(c *gin.Context) {
	test, err := (&service.FreeNodeService{}).TestFreeNode()
	jsonObj(c, test, err)
}
