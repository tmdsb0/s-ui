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
	// Country is the CountryShort of the pinned VPN Gate node, recorded
	// when the pin is made (and on every automatic failover) so a
	// same-country replacement can still be chosen after the node has
	// left the pool. Empty for non-node pins.
	Country string `json:"country" form:"country"`
	// FailoverAlert is why the pinned node is dead but was not replaced
	// (auto_failover off, or no usable same-country node): the exit
	// fails closed and the alert says so until the node recovers, a
	// replacement is found, or the operator re-pins. Empty otherwise.
	FailoverAlert string `json:"failover_alert" form:"failover_alert"`
	// UpdatedAt is unix seconds, as on Client.
	UpdatedAt int64 `json:"updated_at" form:"updated_at" gorm:"default:0;not null"`
}
