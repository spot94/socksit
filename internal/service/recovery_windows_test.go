//go:build windows

package service

import (
	"testing"

	"golang.org/x/sys/windows/svc/mgr"
)

// The runtime ends the process when an engine will not stop, counting on the SCM
// to start a clean service. The SCM repeats the last action for every later
// failure, so a policy that ends in anything but a restart leaves the service
// down for good after a few bad reloads.
func TestRecoveryPolicyAlwaysRestarts(t *testing.T) {
	actions := recoveryActions()
	if len(actions) == 0 {
		t.Fatal("no recovery actions: a failed service would stay stopped")
	}
	for i, a := range actions {
		if a.Type != mgr.ServiceRestart {
			t.Fatalf("action %d has type %d, want a restart", i, a.Type)
		}
		if a.Delay <= 0 {
			t.Fatalf("action %d restarts with no delay: a service that fails on start would spin", i)
		}
	}
}
