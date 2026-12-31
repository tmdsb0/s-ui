package model

// ClientExit pins one client (one employee) to one exit, across every
// inbound that client may use. The client name is the key: names are
// globally unique (ClientService.validateClientName) and the core knows a
// client's connections by that name -- it is their auth_user -- so the
// generated route rule (service/client_exit.go) selects by auth_user and
// needs no inbound dimension. A client with no row here follows its
// inbound's pin, then the ordinary route rules and route.final.
//
// Exit holds the contract value the panel API speaks, not necessarily an
// object tag: "direct", "warp-free" and "exit-vpngate" name objects,
// while "vpngate:<hostname>|<ip>" names one VPN Gate pool node (the
// stable node id getVpnGatePool reports), which materialises as a managed
// openvpn-client endpoint under a derived tag. ClientService.Save keeps
// the row in step when a client is renamed or deleted, so a row naming no
// client is only possible from before that hook existed.
//
// Like InboundExit, Exit is not a foreign key: the object or pool node
// behind it may be absent (warp-free before registration, a VPN Gate node
// that left the pool). Generation fails closed in that case -- the
// client's traffic is rejected rather than sent out another exit -- so a
// missing exit can never silently leak traffic past the exit chosen.
type ClientExit struct {
	Id         uint   `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	ClientName string `json:"client_name" form:"client_name" gorm:"unique;not null"`
	Exit       string `json:"exit" form:"exit" gorm:"not null"`
	// UpdatedAt is unix seconds, as on Client.
	UpdatedAt int64 `json:"updated_at" form:"updated_at" gorm:"default:0;not null"`
}
