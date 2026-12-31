package database

import (
	"path/filepath"
	"testing"

	"github.com/alireza0/s-ui/database/model"
	"github.com/alireza0/s-ui/util"
)

func seededUser(t *testing.T) model.User {
	t.Helper()
	if err := InitDB(filepath.Join(t.TempDir(), "test.db")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if sqlDB, err := GetDB().DB(); err == nil {
			sqlDB.Close()
		}
	})
	var user model.User
	if err := GetDB().First(&user).Error; err != nil {
		t.Fatal(err)
	}
	return user
}

// A fresh database must not accept a known default password: without the
// environment pin the seeded password is random, stored hashed, and printed
// once for the operator.
func TestInitUserSeedsRandomPassword(t *testing.T) {
	t.Setenv("SUI_ADMIN_USERNAME", "")
	t.Setenv("SUI_ADMIN_PASSWORD", "")
	user := seededUser(t)
	if user.Username != "admin" {
		t.Errorf("username = %q, want admin", user.Username)
	}
	if !util.IsHashedPassword(user.Password) {
		t.Error("seeded password is not stored hashed")
	}
	if util.CheckPassword("admin", user.Password) {
		t.Error("seeded password is the old known default")
	}
}

func TestInitUserHonoursEnvironmentPin(t *testing.T) {
	t.Setenv("SUI_ADMIN_USERNAME", "operator")
	t.Setenv("SUI_ADMIN_PASSWORD", "chosen-by-operator")
	user := seededUser(t)
	if user.Username != "operator" {
		t.Errorf("username = %q, want operator", user.Username)
	}
	if !util.CheckPassword("chosen-by-operator", user.Password) {
		t.Error("pinned password does not verify")
	}
}
