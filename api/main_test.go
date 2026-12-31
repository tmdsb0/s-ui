package api

import (
	"os"
	"testing"

	"github.com/alireza0/s-ui/logger"

	"github.com/gin-gonic/gin"
	"github.com/op/go-logging"
)

func TestMain(m *testing.M) {
	// A fresh database seeds a random admin password; pin it so tests can
	// log in as admin/admin. Production never sets this.
	os.Setenv("SUI_ADMIN_PASSWORD", "admin")
	logger.InitLogger(logging.ERROR)
	gin.SetMode(gin.TestMode)
	os.Exit(m.Run())
}
