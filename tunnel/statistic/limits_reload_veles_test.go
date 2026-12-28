package statistic

import (
	"errors"
	"testing"
)

func TestVelesAPILimitSurvivesConfigReload(t *testing.T) {
	m := newLimitManager()
	bob := UserKey{Inbound: "vless-in", User: "bob"}
	m.Set(UserLimit{Inbound: bob.Inbound, User: bob.User, Quota: 100})
	m.AddUsage(bob, 100)
	m.ReplaceConfig(nil)
	if _, err := m.Admit(bob); !errors.Is(err, ErrUserQuotaExceeded) {
		t.Fatalf("a reload lifted the quota set through the API: %v", err)
	}

	// The file wins for a user it lists, and the usage stays.
	m.ReplaceConfig([]UserLimit{{Inbound: bob.Inbound, User: bob.User, Quota: 200}})
	admission, err := m.Admit(bob)
	if err != nil {
		t.Fatalf("the limit of the file is not applied: %v", err)
	}
	admission.Release()
	if used := m.Snapshot(bob.Inbound, bob.User)[0].Used; used != 100 {
		t.Fatalf("used = %d, want 100", used)
	}
	// Now it belongs to the file and leaves with it.
	m.ReplaceConfig(nil)
	if left := m.Snapshot("", ""); len(left) != 0 {
		t.Fatalf("a limit removed from the file is still there: %+v", left)
	}

	// PUT /limits/users replaces everything, whoever set it.
	m.ReplaceConfig([]UserLimit{{Inbound: "vless-in", User: "alice", MaxConns: 1}})
	m.Replace([]UserLimit{{Inbound: bob.Inbound, User: bob.User, MaxConns: 1}})
	m.ReplaceConfig(nil)
	if left := m.Snapshot("", ""); len(left) != 1 || left[0].User != "bob" {
		t.Fatalf("limits after PUT and a reload: %+v", left)
	}
}
