//go:build windows

package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"socksit/internal/config"
	"socksit/internal/engine"
	"socksit/internal/singbox"
)

// writeGeneratedFor writes the config a previous run left behind, generated for
// the given engine version.
func writeGeneratedFor(t *testing.T, dir, engineVersion string) {
	t.Helper()
	c := config.Default()
	c.Proxy.Address = "10.0.0.1"
	c.EngineVersion = engineVersion
	js, err := singbox.GenerateJSON(c)
	if err != nil {
		t.Fatalf("generate fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config.json"), js, 0o600); err != nil {
		t.Fatal(err)
	}
}

// A fake-ip table grown by a 1.13 engine does not survive a 1.14 one: the newer
// engine drops most of it at the first new name and hands the addresses to other
// names. The service starts the table afresh instead — on the way from 1.13 to
// 1.14 and at no other time, because every other table is kept by the engine
// that inherits it.
func TestFakeIPTableIsStartedAfreshOnlyOnTheWayFrom113To114(t *testing.T) {
	for _, tc := range []struct {
		name     string
		previous string // engine the config on disk was written for; "" for no config
		next     string
		renewed  bool
	}{
		{"1.13 to 1.14", "1.13.14", "1.14.9", true},
		{"1.13 to the pinned engine", "1.13.14", "", true},
		{"1.13 stays", "1.13.14", "1.13.14", false},
		{"1.14 stays", "1.14.9", "1.14.9", false},
		{"1.14 to a later 1.14", "1.14.2", "1.14.9", false},
		{"rolled back from 1.14 to 1.13", "1.14.9", "1.13.14", false},
		{"first run", "", "1.14.9", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			log := &syncLog{}
			r := &Runtime{DataDir: dir, log: log}
			if tc.previous != "" {
				writeGeneratedFor(t, dir, tc.previous)
			}
			cfg := config.Default()
			cfg.EngineVersion = tc.next
			cfg.CachePath = filepath.Join(dir, "cache.db")
			if err := os.WriteFile(cfg.CachePath, []byte("a table"), 0o600); err != nil {
				t.Fatal(err)
			}

			r.renewFakeIPTableForNewEngine(cfg)

			_, err := os.Stat(cfg.CachePath)
			if gone := os.IsNotExist(err); gone != tc.renewed {
				t.Errorf("table removed = %v, want %v", gone, tc.renewed)
			}
			if r.dnsFlushPending != tc.renewed {
				t.Errorf("Windows DNS cache flush pending = %v, want %v", r.dnsFlushPending, tc.renewed)
			}
			if said := strings.Contains(log.String(), "started the fake-ip table afresh"); said != tc.renewed {
				t.Errorf("log says the table was started afresh = %v, want %v; log:\n%s", said, tc.renewed, log.String())
			}
		})
	}
}

// A previous run that left a config but no table (the cache was removed by hand,
// say) still leaves Windows remembering its addresses.
func TestWindowsIsMadeToForgetEvenWhenThereWasNoTableToRemove(t *testing.T) {
	dir := t.TempDir()
	r := &Runtime{DataDir: dir}
	writeGeneratedFor(t, dir, "1.13.14")
	cfg := config.Default()
	cfg.EngineVersion = "1.14.9"
	cfg.CachePath = filepath.Join(dir, "cache.db")

	r.renewFakeIPTableForNewEngine(cfg)
	if !r.dnsFlushPending {
		t.Error("no flush is pending")
	}
}

func TestDNSFlushIsLoggedAndItsFailureSaysWhatItCosts(t *testing.T) {
	log := &syncLog{}
	var calls int
	r := &Runtime{log: log, flushDNS: func() error { calls++; return nil }}
	r.flushDNSCache()
	if calls != 1 || !strings.Contains(log.String(), "flushed the Windows DNS cache") {
		t.Errorf("calls = %d, log:\n%s", calls, log.String())
	}

	log = &syncLog{}
	r = &Runtime{log: log, flushDNS: func() error { return errors.New("access denied") }}
	r.flushDNSCache()
	if got := log.String(); !strings.Contains(got, "WARN") || !strings.Contains(got, "access denied") || !strings.Contains(got, "up to 10 minutes") {
		t.Errorf("log:\n%s", got)
	}
}

// A console run is somebody trying a build out; the machine's resolver cache is
// not theirs to lose. Nothing must reach the real flush from a test either.
func TestConsoleRunDoesNotFlushTheDNSCache(t *testing.T) {
	log := &syncLog{}
	r := &Runtime{log: log} // underSCM false, no seam: the real flush is the only one there is
	r.flushDNSCache()
	if got := log.String(); got != "" {
		t.Errorf("a console run flushed, or tried to:\n%s", got)
	}
}

// The whole path: the service comes up on the engine of the previous release,
// fetches the pinned one and switches to it. The table is started afresh at that
// switch and Windows is told to forget once — and only once the new engine is
// there to answer.
func TestSwitchTo114StartsTheTableAfreshAndFlushesOnce(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	var up atomic.Bool
	up.Store(true)
	rig.k.healthy = func(*engine.Supervisor) bool { return up.Load() }
	var flushes atomic.Int32
	rig.r.flushDNS = func() error { flushes.Add(1); return nil }
	rig.r.obtainEngine = func(_ context.Context, dest string) error {
		rig.put(dest, fakePinned)
		return nil
	}
	cache := filepath.Join(rig.r.DataDir, "cache.db")
	if err := os.WriteFile(cache, []byte("grown by the old engine"), 0o600); err != nil {
		t.Fatal(err)
	}
	kl := startKeeperLoop(t, rig)

	// On the old engine nothing is touched: its table is its own.
	kl.awaitStart(t, fakeOld)
	time.Sleep(3 * dnsFlushPoll)
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("the table was removed while the old engine still runs: %v", err)
	}
	if n := flushes.Load(); n != 0 {
		t.Fatalf("%d flushes before any engine change", n)
	}

	// The new engine is slow to come up; until it answers, flushing would only
	// make Windows ask a resolver that is not there.
	up.Store(false)
	kl.goOnline()
	kl.awaitStart(t, fakePinned)
	if _, err := os.Stat(cache); !os.IsNotExist(err) {
		t.Errorf("the old engine's table is still there for the new engine (stat: %v)", err)
	}
	time.Sleep(3 * dnsFlushPoll)
	if n := flushes.Load(); n != 0 {
		t.Errorf("%d flushes before the new engine was up", n)
	}
	up.Store(true)
	rig.log.await(t, "flushed the Windows DNS cache")

	// A later restart is the new engine inheriting its own table: nothing to do.
	rig.r.signalRestart()
	kl.awaitStart(t, fakePinned)
	time.Sleep(3 * dnsFlushPoll)
	if n := flushes.Load(); n != 1 {
		t.Errorf("%d flushes in all, want 1", n)
	}
	if n := strings.Count(rig.log.String(), "started the fake-ip table afresh"); n != 1 {
		t.Errorf("the table was started afresh %d times, want once; log:\n%s", n, rig.log.String())
	}
}

// A new engine that does not run is rolled back, and by then the table is gone:
// the old engine starts with an empty one, so Windows must forget all the same.
func TestRollbackAfterTheTableWasRenewedStillFlushes(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	var flushes atomic.Int32
	rig.r.flushDNS = func() error { flushes.Add(1); return nil }
	rig.r.obtainEngine = func(_ context.Context, dest string) error {
		rig.put(dest, fakeCrashes)
		return nil
	}
	kl := startKeeperLoop(t, rig)

	kl.awaitStart(t, fakeOld)
	kl.goOnline()
	kl.awaitStart(t, fakeOld) // back on the old engine after the detour
	rig.log.await(t, "flushed the Windows DNS cache")
	time.Sleep(3 * dnsFlushPoll)
	if n := flushes.Load(); n != 1 {
		t.Errorf("%d flushes, want 1", n)
	}
}
