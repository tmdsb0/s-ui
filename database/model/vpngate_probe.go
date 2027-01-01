package model

// VpnGateProbeState is the persisted result of the last real probe of one
// VPN Gate pool node, keyed by the node's stable id ("<hostname>|<ip>",
// the id getVpnGatePool reports). The pool table itself is replaced
// wholesale on every refresh, so probe results live in their own table:
// they survive a refresh and a panel restart, and a node that leaves and
// later rejoins the pool keeps its last measured state (reported stale
// once it is older than twice the probe interval).
//
// State is the health vocabulary the API already speaks -- "ready" for a
// node whose tunnel carried the exit-IP probe, "failed" for one that did
// not -- and Category is the finer classification of the probe outcome:
// "ok", "timeout", "auth_failed", "unreachable" or "error". Only a real
// dial through a temporary (or the materialised) openvpn-client endpoint
// writes a row here; the pool list's ping column never does.
type VpnGateProbeState struct {
	Id           uint   `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	NodeID       string `json:"node_id" form:"node_id" gorm:"unique;not null"`
	CountryShort string `json:"country_short" form:"country_short" gorm:"index"`
	State        string `json:"state" form:"state" gorm:"not null"`
	Category     string `json:"category" form:"category" gorm:"not null"`
	ExitIP       string `json:"exit_ip" form:"exit_ip"`
	LatencyMs    int    `json:"latency_ms" form:"latency_ms"`
	Error        string `json:"error" form:"error"`
	// PendingFailures/PendingFailureAt/PendingCategory debounce a
	// ready row: one failed probe against a ready cache only records
	// a pending failure here and keeps State/Category/ExitIP ready;
	// a second consecutive failure degrades the row to failed. An ok
	// probe clears them. Added by AutoMigrate on existing databases.
	PendingFailures  int    `json:"pending_failures" form:"pending_failures" gorm:"default:0;not null"`
	PendingFailureAt int64  `json:"pending_failure_at" form:"pending_failure_at" gorm:"default:0;not null"`
	PendingCategory  string `json:"pending_category" form:"pending_category"`
	// LastCheck is unix seconds of the completed probe.
	LastCheck int64 `json:"last_check" form:"last_check" gorm:"default:0;not null"`
}

// VpnGateExitSwitch is one automatic same-country failover of a pinned
// VPN Gate exit: a per-client pin (Scope "client", ClientName set) or
// the manual exit-vpngate selection (Scope "manual") whose node was
// judged dead and replaced by the lowest-latency usable node of the
// same country. The history is kept so the operator can see that an
// employee's exit IP moved, when, and why; the original node recovering
// never switches back, so the newest row per scope is the current
// explanation for where the exit sits.
type VpnGateExitSwitch struct {
	Id         uint   `json:"id" form:"id" gorm:"primaryKey;autoIncrement"`
	Scope      string `json:"scope" form:"scope" gorm:"index;not null"` // "client" or "manual"
	ClientName string `json:"client_name" form:"client_name" gorm:"index"`
	FromNodeID string `json:"from_node_id" form:"from_node_id" gorm:"not null"`
	ToNodeID   string `json:"to_node_id" form:"to_node_id" gorm:"not null"`
	Country    string `json:"country" form:"country"`
	Reason     string `json:"reason" form:"reason"`
	// CreatedAt is unix seconds.
	CreatedAt int64 `json:"created_at" form:"created_at" gorm:"default:0;not null"`
}
