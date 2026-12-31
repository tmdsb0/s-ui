package cmd

import (
	"runtime/debug"
	"testing"
)

// -v reported the sing-box version from dep.Version, which under go.mod's
// replace is the upstream release the extended fork replaced, not the core
// in the binary. The replacement is the version that has to be shown.
func TestCoreVersionReportsReplacement(t *testing.T) {
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/gin-gonic/gin", Version: "v1.13.0"},
		{
			Path:    "github.com/sagernet/sing-box",
			Version: "v1.14.12",
			Replace: &debug.Module{
				Path:    "github.com/deposist/sing-box-extended",
				Version: "v1.14.10-extended-2.7.12",
			},
		},
	}}
	want := "v1.14.10-extended-2.7.12 (github.com/deposist/sing-box-extended)"
	if got := coreVersion(info); got != want {
		t.Errorf("coreVersion = %q, want %q", got, want)
	}
}

func TestCoreVersionWithoutReplacement(t *testing.T) {
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/sagernet/sing-box", Version: "v1.14.12"},
	}}
	if got := coreVersion(info); got != "v1.14.12" {
		t.Errorf("coreVersion = %q, want %q", got, "v1.14.12")
	}
}

func TestCoreVersionMissing(t *testing.T) {
	if got := coreVersion(nil); got != "" {
		t.Errorf("coreVersion(nil) = %q, want empty", got)
	}
	info := &debug.BuildInfo{Deps: []*debug.Module{
		{Path: "github.com/gin-gonic/gin", Version: "v1.13.0"},
	}}
	if got := coreVersion(info); got != "" {
		t.Errorf("coreVersion without sing-box = %q, want empty", got)
	}
}
