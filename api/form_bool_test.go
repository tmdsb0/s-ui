package api

import "testing"

// The frontend posts auto_failover/enabled as 'true'/'false' strings:
// 'false' must never parse as true.
func TestParseFormBool(t *testing.T) {
	for value, want := range map[string]bool{
		"true":  true,
		"1":     true,
		"false": false,
		"0":     false,
		"":      false,
		"yes":   false,
		"TRUE":  false,
	} {
		if got := parseFormBool(value); got != want {
			t.Errorf("parseFormBool(%q) = %v, want %v", value, got, want)
		}
	}
}
