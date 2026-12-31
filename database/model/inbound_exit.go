package model

// InboundExit pins one inbound to one exit: the tag of an outbound or an
// endpoint (direct, warp-free, exit-vpngate, or any other dialable object)
// that all of the inbound's traffic must leave through. An inbound with no
// row here follows the ordinary route rules and route.final.
//
// The mapping is keyed by tag, not by inbound id, because the generated
// route rule names the inbound by tag and tags are unique across inbounds.
// ConfigService.Save keeps the row in step when an inbound is renamed or
// deleted (service/inbound_exit.go), so a row naming no inbound is only
// possible from before that hook existed; config generation ignores it.
//
// ExitTag is not a foreign key: the exit object may not exist yet when the
// mapping is saved (the free node before it is registered, the VPN Gate
// group before its first fetch). Generation fails closed in that case --
// the inbound's traffic is rejected rather than sent out the default
// route -- so a missing exit can never silently leak traffic past the
// exit the operator chose.
type InboundExit struct {
	Id         uint   `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	InboundTag string `json:"inbound_tag" form:"inbound_tag" gorm:"unique;not null"`
	ExitTag    string `json:"exit_tag" form:"exit_tag" gorm:"not null"`
	// UpdatedAt is unix seconds, as on Client.
	UpdatedAt int64 `json:"updated_at" form:"updated_at" gorm:"default:0;not null"`
}
