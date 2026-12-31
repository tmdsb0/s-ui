package cronjob

import (
	"context"
	"time"

	"github.com/alireza0/s-ui/logger"
	"github.com/alireza0/s-ui/service"
)

type VpnGateJob struct {
	service.VpnGateService
}

func NewVpnGateJob() *VpnGateJob {
	return &VpnGateJob{}
}

// Run is polled hourly and refreshes only when the pool is enabled and due
// (service.VpnGateRefreshDue), so the configured interval applies without a
// panel restart and a disabled pool never dials out. A failed refresh keeps
// the old pool; the error is recorded in the pool status by the service.
func (s *VpnGateJob) Run() {
	due, err := s.VpnGateService.VpnGateRefreshDue(time.Now())
	if err != nil {
		logger.Warning("VpnGateJob: refresh due check failed: ", err)
		return
	}
	if !due {
		return
	}
	if _, err := s.VpnGateService.RefreshVpnGate(context.Background()); err != nil {
		logger.Warning("VpnGateJob: refresh failed, keeping old pool: ", err)
	}
}
