package model

// VpnGateNode is one row of the VPN Gate exit pool: a volunteer OpenVPN
// server from the public VPN Gate list (https://www.vpngate.net/api/iphone/),
// refreshed wholesale by service.RefreshVpnGate. The pool is a cache of that
// list, not configuration: a refresh replaces every row, and the selected
// rows are materialised as managed openvpn-client endpoints behind the
// exit-vpngate urltest group.
//
// Class is a keyword heuristic over Operator and Hostname (see
// service.classifyVpnGate), not a verified residential/datacenter
// determination, and ClassReason records which keyword decided it.
//
// OpenVPNConfig holds the decoded OpenVPN client configuration text (the
// list's OpenVPN_ConfigData_Base64 column, decoded once at fetch time so a
// malformed config is rejected before it can be selected). It is never
// serialised to the API: the pool status carries the selected nodes'
// metadata only.
type VpnGateNode struct {
	Id           uint   `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	Hostname     string `json:"hostname" form:"hostname" gorm:"index"`
	IP           string `json:"ip" form:"ip"`
	CountryLong  string `json:"country_long" form:"country_long"`
	CountryShort string `json:"country_short" form:"country_short" gorm:"index"`
	// Ping is milliseconds as the list reports it; 0 means the list gave no
	// usable value, and selection sorts those last within their class.
	Ping     int    `json:"ping" form:"ping"`
	Speed    int64  `json:"speed" form:"speed"`
	Sessions int    `json:"sessions" form:"sessions"`
	Operator string `json:"operator" form:"operator"`
	Score    int64  `json:"score" form:"score"`

	OpenVPNConfig string `json:"-" form:"-"`

	// Class is "residential", "datacenter" or "unknown".
	Class       string `json:"class" form:"class" gorm:"index"`
	ClassReason string `json:"class_reason" form:"class_reason"`

	// Selected marks the rows the last refresh chose for the exit group;
	// Tag is the managed endpoint's tag (vpngate-<country>-<n>) and is
	// empty for rows that were not selected.
	Selected bool   `json:"selected" form:"selected" gorm:"index"`
	Tag      string `json:"tag,omitempty" form:"tag"`

	// FetchedAt is the unix time of the refresh that stored this row.
	FetchedAt int64 `json:"fetched_at" form:"fetched_at"`
}
