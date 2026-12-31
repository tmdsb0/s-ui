//go:build with_wireguard

package core

import (
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/protocol/warp"
)

func registerWarpEndpoint(registry *endpoint.Registry) {
	warp.RegisterEndpoint(registry)
}
