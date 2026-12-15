//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows"

	"socksit/internal/config"
	"socksit/internal/enginedl"
	"socksit/internal/singbox"
)

// Why the fake-ip table is started afresh when the engine moves from 1.13 to 1.14.
//
// The table lives in cache.db together with a position: how far into the address
// range the engine has got. A 1.14 engine trusts that position — before it gives
// out its first new address it takes the next 1024 addresses for itself and
// deletes whatever names were recorded there. A 1.13 engine does not leave a
// position that can be trusted. It deletes the record when it starts; what it
// writes back, ten seconds after a new name, is where it stood after the first
// new name of that run, whatever it gave out since; and it never gets to write
// on exit, because the supervisor terminates it. So a table grown by 1.13 has
// nearly all of its names above the recorded position, or no record at all.
//
// Handed such a table, 1.14 either empties it at start (no record) or drops
// most of it seconds later, at the first new name (stale record) — and then
// gives the freed addresses to other names. Which names keep their address
// depends on where each happened to sit. Measured on a real machine, with the
// record in place: every name checked had a new address after the first lookup
// of a new name.
//
// Nothing is gained by letting that happen piecemeal, so the service does it
// once and in the open: the cache is removed before the first 1.14 engine
// starts, and every name gets its address from a table the new engine keeps.
//
// What programs resolved before the switch is then wrong for up to ten minutes,
// the TTL of a fake answer: a connection to such an address reaches nothing, or
// a name the address has been given to since. For answers held by Windows this
// does not last: on Windows 11 the resolver cache was seen to drop them by
// itself when the tunnel adapter is re-created. The service flushes that cache
// all the same once the new engine answers, so that the outcome does not rest
// on what a given Windows does at an adapter change. Programs that keep their
// own DNS cache are reached by neither and settle when their entries expire.
//
// A table grown by 1.14 has a position that can be trusted, by 1.14 and by 1.13
// alike, so this happens on the way up only, and once.

// dnsFlushPoll is how often the supervise loop looks whether the engine that
// got the new table is up yet.
const dnsFlushPoll = 500 * time.Millisecond

// renewFakeIPTableForNewEngine removes the persisted fake-ip table when the
// engine about to start is 1.14 or later and the previous generated config was
// written for a 1.13 engine. It runs after the engine for this start is settled
// and before the new config replaces the previous one on disk.
func (r *Runtime) renewFakeIPTableForNewEngine(cfg *config.Config) {
	if singbox.ForEngineBefore114(cfg) {
		return
	}
	prev, err := os.ReadFile(r.genPath())
	if err != nil {
		return // no previous run to inherit a table from
	}
	if before, ok := singbox.WrittenForEngineBefore114(prev); !ok || !before {
		return
	}
	engineNow := cfg.EngineVersion
	if engineNow == "" {
		engineNow = enginedl.Version
	}
	if err := os.Remove(cfg.CachePath); err != nil && !os.IsNotExist(err) {
		// The engine will deal with the table itself, less tidily.
		r.logf("WARN", "the engine changed from the 1.13 line to sing-box %s, but the fake-ip table could not be started afresh: %v", engineNow, err)
	} else {
		r.logf("INFO", "the engine changed from the 1.13 line to sing-box %s: started the fake-ip table afresh — one written by a 1.13 engine does not survive the newer one", engineNow)
	}
	// Either way names are about to get new addresses.
	r.dnsFlushPending = true
}

// flushDNSCache makes Windows forget the answers it has cached, so that names
// are asked of the engine again. Only the installed service does it for real: a
// console run is somebody trying things out on a machine whose resolver cache is
// not ours to drop.
func (r *Runtime) flushDNSCache() {
	flush := r.flushDNS
	if flush == nil {
		if !r.underSCM {
			return
		}
		flush = flushWindowsDNSCache
	}
	if err := flush(); err != nil {
		r.logf("WARN", "could not flush the Windows DNS cache: %v — if Windows still holds answers from before the engine change, connections to those names fail for up to 10 minutes", err)
		return
	}
	r.logf("INFO", "flushed the Windows DNS cache: names are resolved again and get addresses from the new fake-ip table")
}

var procDnsFlushResolverCache = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// flushWindowsDNSCache empties the Windows resolver cache, as `ipconfig /flushdns` does.
func flushWindowsDNSCache() error {
	if err := procDnsFlushResolverCache.Find(); err != nil {
		return err
	}
	ok, _, err := procDnsFlushResolverCache.Call()
	if ok != 0 {
		return nil
	}
	// The call reports failure as FALSE and does not promise a last error.
	if errno, isErrno := err.(windows.Errno); isErrno && errno != 0 {
		return fmt.Errorf("DnsFlushResolverCache: %w", err)
	}
	return errors.New("DnsFlushResolverCache reported failure")
}
