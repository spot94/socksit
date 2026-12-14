//go:build windows

package service

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"socksit/assets"
	"socksit/internal/config"
	"socksit/internal/engine"
	"socksit/internal/enginedl"
	"socksit/internal/singbox"
)

// Why the service looks after its own engine.
//
// Every build is written for one sing-box release (enginedl.Version): the config
// it generates uses that release's schema. An MSI upgrade replaces the engine
// together with socksit.exe, but an update that swaps socksit.exe in place is
// carried out by the *previous* version's code, which knows nothing about what
// the new build needs — so after it the new socksit.exe sits next to the old
// engine. The new build has to notice that by itself, on every start.
//
// The rules, in the order they matter to a user:
//
//  1. The tunnel never waits for a download. A working engine of another version
//     is used as it is, with a config generated in the shape that engine
//     understands (config.EngineVersion), while the pinned one is fetched in the
//     background.
//  2. Nothing replaces the live engine until it is verified, on disk next to it
//     (sing-box.exe.new), and has accepted the real config with `sing-box check`.
//  3. The swap is two renames made while no engine runs; the engine that worked
//     is kept (sing-box.exe.old) until the new one has run for a trial period.
//  4. If the new engine cannot be started, or keeps exiting, the old one is put
//     back and the pinned one is left alone for a day (sing-box.exe.rejected).
//
// All of these files live next to the engine, in the install directory. That is
// deliberate: it is writable by administrators only. The data directory is
// writable by ordinary users, and an executable staged there would be an
// executable a user can swap before LocalSystem runs it.

const (
	engineFetchAfter    = 15 * time.Second // first attempt: let the network and the tunnel come up
	engineFetchRetryMin = time.Minute      // after a failed attempt, doubling up to...
	engineFetchRetryMax = 30 * time.Minute
	engineRecheck       = time.Hour        // how often to look again when there is nothing to fetch
	engineFetchTimeout  = 30 * time.Minute // one attempt, all sources together: ~80 MiB at 50 KiB/s
	engineTrial         = 2 * time.Minute  // how long a new engine must run before the old one is dropped
	engineRejectFor     = 24 * time.Hour   // how long a rolled-back engine is left alone
	engineLookAgain     = time.Second      // pause before asking an engine that would not answer once more
)

// engineLooks is how many times an engine that does not answer is asked before
// it is taken to be unusable.
const engineLooks = 3

// engineKeeper decides which engine file the service runs. All of its methods
// are safe to call from any goroutine; the ones that move files (settle,
// rollback) must only be called while no engine is running.
type engineKeeper struct {
	live    string // the file the supervisor starts
	dataDir string // where `sing-box check` keeps its temporary config
	app     string // this build's version; a rejection applies to one build
	manage  bool   // may fetch and replace the engine, not just look at it

	// Seams. Production values are set by Runtime.engines.
	inspect func(ctx context.Context, path string) enginedl.Info
	check   func(enginePath string, js []byte) error
	healthy func(sup *engine.Supervisor) bool
	logf    func(level, format string, args ...any)
	audit   func(action, object string)
	now     func() time.Time

	fetchAfter, retryMin, retryMax, recheck, trial, lookAgain time.Duration

	mu      sync.Mutex
	seen    map[string]seenEngine // verdicts by path, good while the file is unchanged
	said    string                // what the log was last told, so a reload does not repeat it
	current atomic.Value          // enginedl.Info of the live engine, for Status
}

type seenEngine struct {
	size int64
	mod  time.Time
	info enginedl.Info
}

// engineRejection is the content of sing-box.exe.rejected.
type engineRejection struct {
	Engine string    `json:"engine"`
	App    string    `json:"app"`
	At     time.Time `json:"at"`
	Reason string    `json:"reason"`
}

func (k *engineKeeper) staged() string { return k.live + ".new" }
func (k *engineKeeper) backup() string { return k.live + ".old" }
func (k *engineKeeper) marker() string { return k.live + ".rejected" }

// engines returns the runtime's engine keeper, building the production one on
// first use. The service replaces its engine only when it is the installed
// service: a console run uses whatever engine the developer pointed it at. A
// build with the engine compiled in extracts the right one itself.
func (r *Runtime) engines() *engineKeeper {
	r.keeperOnce.Do(func() {
		if r.keeper != nil {
			return // a test brought its own
		}
		r.keeper = &engineKeeper{
			live:    r.EnginePath,
			dataDir: r.DataDir,
			app:     r.Version,
			manage:  r.underSCM && !assets.Embedded(),
			inspect: enginedl.Inspect,
			check: func(enginePath string, js []byte) error {
				return singbox.CheckBytesInDir(enginePath, js, r.DataDir)
			},
			healthy: func(sup *engine.Supervisor) bool { return sup.State() == engine.StateRunning },
			logf:    r.logf,
			audit: func(action, object string) {
				if r.audit != nil {
					r.audit.Log("service", action, object)
				}
			},
			now:        time.Now,
			fetchAfter: engineFetchAfter,
			retryMin:   engineFetchRetryMin,
			retryMax:   engineFetchRetryMax,
			recheck:    engineRecheck,
			trial:      engineTrial,
			lookAgain:  engineLookAgain,
		}
	})
	return r.keeper
}

func engineUsable(info enginedl.Info) bool {
	return info.Kind == enginedl.Pinned || info.Kind == enginedl.Other
}

// engineShape is the config.EngineVersion for an engine: empty for the pinned
// one, the reported version for any other.
func engineShape(info enginedl.Info) string {
	if info.Kind == enginedl.Other {
		return info.Version
	}
	return ""
}

// look classifies the engine at path. Classifying means hashing ~80 MiB and
// possibly running the file, and the answer cannot change while the file does
// not, so it is remembered against the file's size and modification time.
func (k *engineKeeper) look(path string) enginedl.Info {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		delete(k.seen, path)
		return enginedl.Info{Kind: enginedl.Missing}
	}
	if s, ok := k.seen[path]; ok && s.size == fi.Size() && s.mod.Equal(fi.ModTime()) {
		return s.info
	}
	info := k.inspect(context.Background(), path)
	// "Broken" may be an antivirus holding the file for a moment; ask again next time.
	if info.Kind != enginedl.Broken {
		if k.seen == nil {
			k.seen = map[string]seenEngine{}
		}
		k.seen[path] = seenEngine{size: fi.Size(), mod: fi.ModTime(), info: info}
	}
	return info
}

func (k *engineKeeper) forget() { k.seen = nil }

// remember records a verdict reached some other way than by looking — for a file
// that was just renamed into place, the verdict it had under its old name.
func (k *engineKeeper) remember(path string, info enginedl.Info) {
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	if k.seen == nil {
		k.seen = map[string]seenEngine{}
	}
	k.seen[path] = seenEngine{size: fi.Size(), mod: fi.ModTime(), info: info}
}

// lookHard is look for a decision that costs something if it is wrong: taking
// the tunnel down, or rolling an engine back for a day. A file that is there but
// does not answer may be in an antivirus's hands for a moment — a freshly
// written or renamed executable is exactly what gets scanned — so it is asked a
// few times before it is called unusable.
func (k *engineKeeper) lookHard(path string) enginedl.Info {
	info := k.look(path)
	for i := 1; i < engineLooks && info.Kind == enginedl.Broken; i++ {
		time.Sleep(k.lookAgain)
		info = k.look(path)
	}
	return info
}

// accepts reports whether the engine at path takes cfg, generated in the shape
// that engine understands.
func (k *engineKeeper) accepts(path string, info enginedl.Info, cfg *config.Config) error {
	c := *cfg
	c.EngineVersion = engineShape(info)
	js, err := singbox.GenerateJSON(&c)
	if err != nil {
		return err
	}
	return k.check(path, js)
}

// settle is called with no engine running, right before the config is generated.
// It moves a staged engine into place if it is fit to run, puts the previous one
// back if the live file cannot be run, and reports which engine the config has to
// be generated for ("" means the pinned one). An error means there is no engine
// to run at all.
func (k *engineKeeper) settle(cfg *config.Config) (version string, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()

	live := k.lookHard(k.live)
	if k.manage {
		live = k.adoptStaged(live, cfg)
		if !engineUsable(live) && fileExists(k.backup()) {
			live = k.restore("the new engine cannot be run")
		}
	}
	k.current.Store(live)

	switch live.Kind {
	case enginedl.Pinned:
		k.say("")
		return "", nil
	case enginedl.Other:
		switch {
		case !k.manage:
			k.say(fmt.Sprintf("the engine at %s is sing-box %s; this build is made for %s — running it with a config in its own format", k.live, live.Version, enginedl.Version))
		case k.barred(live):
			k.say(fmt.Sprintf("staying on sing-box %s: sing-box %s was rolled back on this machine and will be tried again within %s, or after the next SocksIt update", live.Version, enginedl.Version, engineRejectFor))
		default:
			k.say(fmt.Sprintf("the engine at %s is sing-box %s; this build is made for %s — the tunnel starts on the current engine while %s is downloaded", k.live, live.Version, enginedl.Version, enginedl.Version))
		}
		return live.Version, nil
	default:
		what := "is missing"
		if live.Kind == enginedl.Broken {
			what = "cannot be run"
		}
		if k.manage {
			return "", fmt.Errorf("the engine at %s %s; sing-box %s is being downloaded and the tunnel starts as soon as it arrives", k.live, what, enginedl.Version)
		}
		return "", fmt.Errorf("the engine at %s %s", k.live, what)
	}
}

// adoptStaged moves a staged engine into place when it is the pinned one and has
// accepted the config. It returns the verdict on whatever is live afterwards.
func (k *engineKeeper) adoptStaged(live enginedl.Info, cfg *config.Config) enginedl.Info {
	next := k.look(k.staged())
	if next.Kind == enginedl.Missing {
		return live
	}
	if next.Kind == enginedl.Broken {
		// It may only be held by an antivirus for a moment. Leave it: the next
		// restart looks again, and the next download replaces it.
		return live
	}
	if next.Kind != enginedl.Pinned || live.Kind == enginedl.Pinned || k.barred(live) {
		// A leftover: staged by another build, or no longer wanted.
		_ = os.Remove(k.staged())
		k.forget()
		return live
	}
	if err := k.accepts(k.staged(), next, cfg); err != nil && engineUsable(live) {
		if k.accepts(k.live, live, cfg) != nil {
			// Neither engine takes this config, so the config is at fault. The
			// caller's own check will say so; the staged engine waits for a good one.
			return live
		}
		k.reject("it refused a config the current engine accepts: " + firstLine(err))
		return live
	}

	// With nothing usable in place there is nothing to keep, and nothing to lose
	// by trying the staged engine even on a config it did not accept.
	kept := engineUsable(live)
	_ = os.Remove(k.backup())
	if kept {
		if err := renameWithRetry(k.live, k.backup()); err != nil {
			k.logf("ERROR", "engine: could not set aside %s to replace it (still on sing-box %s; trying again at the next restart): %v", k.live, live.Version, err)
			return live
		}
	}
	if err := renameWithRetry(k.staged(), k.live); err != nil {
		if kept {
			_ = renameWithRetry(k.backup(), k.live)
		}
		k.forget()
		k.logf("ERROR", "engine: could not move sing-box %s into place (trying again at the next restart): %v", enginedl.Version, err)
		return k.lookHard(k.live)
	}
	// The same bytes under another name: the verdict moves with them. Asking the
	// file again right after the rename is when an antivirus is most likely to be
	// holding it, and a wrong "unusable" here would roll back a good engine.
	k.forget()
	k.remember(k.live, next)

	from := "no usable engine"
	if kept {
		from = "sing-box " + live.Version
		k.logf("INFO", "engine: replaced sing-box %s with %s; the previous one is kept at %s until the new one has run for %s", live.Version, enginedl.Version, k.backup(), k.trial)
	} else {
		k.logf("INFO", "engine: installed sing-box %s at %s", enginedl.Version, k.live)
	}
	k.audit("replaced the engine", fmt.Sprintf("%s → sing-box %s (%s)", from, enginedl.Version, k.live))
	return next
}

// restore puts the previous engine back and leaves the pinned one alone for a
// while. Caller holds the lock; no engine may be running.
func (k *engineKeeper) restore(reason string) enginedl.Info {
	if err := renameWithRetry(k.backup(), k.live); err != nil {
		k.logf("ERROR", "engine: could not put the previous engine back from %s: %v", k.backup(), err)
		return k.lookHard(k.live)
	}
	k.forget()
	k.bar(reason)
	back := k.lookHard(k.live)
	k.logf("ERROR", "engine: rolled back from sing-box %s to %s — %s. It will be tried again within %s, or after the next SocksIt update", enginedl.Version, back.Version, reason, engineRejectFor)
	k.audit("rolled back the engine", fmt.Sprintf("sing-box %s → %s (%s): %s", enginedl.Version, back.Version, k.live, reason))
	return back
}

// reject drops a staged engine that must not replace the live one.
func (k *engineKeeper) reject(reason string) {
	_ = os.Remove(k.staged())
	k.forget()
	k.bar(reason)
	k.logf("ERROR", "engine: the downloaded sing-box %s was not installed — %s. It will be tried again within %s, or after the next SocksIt update", enginedl.Version, reason, engineRejectFor)
	k.audit("rejected a downloaded engine", fmt.Sprintf("sing-box %s (%s): %s", enginedl.Version, k.staged(), reason))
}

// bar records that the pinned engine failed on this machine, so that it is not
// downloaded and tried again on every start.
func (k *engineKeeper) bar(reason string) {
	b, _ := json.Marshal(engineRejection{Engine: enginedl.Version, App: k.app, At: k.now(), Reason: reason})
	if err := os.WriteFile(k.marker(), b, 0o644); err != nil {
		k.logf("WARN", "engine: could not record the failure in %s (the engine may be downloaded again on the next start): %v", k.marker(), err)
	}
}

// barred reports whether the pinned engine is to be left alone for now. Having
// no usable engine at all overrides that: a tunnel that cannot start has nothing
// to lose from another attempt.
func (k *engineKeeper) barred(live enginedl.Info) bool {
	return engineUsable(live) && k.rejectedNow()
}

// rejectedNow reports whether a rollback of the pinned engine is on record. A
// record made by another build, or for another engine, does not count: the new
// build may well generate a config the engine likes.
func (k *engineKeeper) rejectedNow() bool {
	b, err := os.ReadFile(k.marker())
	if err != nil {
		return false
	}
	var rj engineRejection
	if json.Unmarshal(b, &rj) != nil || rj.Engine != enginedl.Version || rj.App != k.app {
		return false
	}
	age := k.now().Sub(rj.At)
	return age >= 0 && age < engineRejectFor
}

// say logs a standing condition once, not on every reload.
func (k *engineKeeper) say(msg string) {
	if msg == k.said {
		return
	}
	k.said = msg
	if msg != "" {
		k.logf("WARN", "engine: %s", msg)
	}
}

// validate checks a candidate config against the engine the next run will use:
// the staged one if it is about to be adopted, else the live one. It runs while
// the current engine is still up, so a staged engine that refuses a config the
// live one accepts is dropped here, without the tunnel ever going down for it.
func (k *engineKeeper) validate(cfg *config.Config) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	live := k.look(k.live)
	if k.manage && live.Kind != enginedl.Pinned && !k.barred(live) {
		if next := k.look(k.staged()); next.Kind == enginedl.Pinned {
			errNext := k.accepts(k.staged(), next, cfg)
			if errNext == nil {
				return nil
			}
			if !engineUsable(live) {
				return errNext
			}
			if errLive := k.accepts(k.live, live, cfg); errLive != nil {
				return errLive // the config is at fault
			}
			k.reject("it refused a config the current engine accepts: " + firstLine(errNext))
			return nil
		}
	}
	return k.accepts(k.live, live, cfg)
}

// onTrial reports whether the live engine has replaced another one that is still
// kept. The backup file is the whole record, so a trial survives a restart of
// the service.
func (k *engineKeeper) onTrial() bool {
	return k.manage && fileExists(k.backup())
}

// confirm ends the trial: the new engine has run, the previous one can go.
func (k *engineKeeper) confirm() {
	k.mu.Lock()
	defer k.mu.Unlock()
	if err := os.Remove(k.backup()); err != nil {
		if !os.IsNotExist(err) {
			k.logf("WARN", "engine: could not remove the previous engine at %s: %v", k.backup(), err)
		}
		return
	}
	_ = os.Remove(k.marker())
	k.logf("INFO", "engine: sing-box %s has run for %s; removed the previous engine", enginedl.Version, k.trial)
}

// rollback is called when the supervisor has given up on the engine. If that
// engine was on trial, the previous one is put back and true is returned: the
// caller should start again at once instead of waiting for a config change.
func (k *engineKeeper) rollback(reason string) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.manage || !fileExists(k.backup()) {
		return false
	}
	return engineUsable(k.restore(reason))
}

// needsFetch reports whether the pinned engine should be downloaded now.
func (k *engineKeeper) needsFetch() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.manage {
		return false
	}
	live := k.look(k.live)
	if live.Kind == enginedl.Pinned || k.barred(live) {
		return false
	}
	// Otherwise it is downloaded already and waits for the next restart.
	return k.look(k.staged()).Kind != enginedl.Pinned
}

// status adds the engine's version to the status map.
func (k *engineKeeper) status(m map[string]any) {
	info, _ := k.current.Load().(enginedl.Info)
	if info.Version == "" {
		return
	}
	m["engine_version"] = info.Version
	if info.Kind != enginedl.Pinned {
		m["engine_wanted"] = enginedl.Version
	}
}

// superviseEngine fetches the pinned engine whenever the live one is not it, and
// asks the supervise loop to restart once it is staged. Failures are retried for
// as long as the service runs: without a network the tunnel simply stays on the
// engine it has.
func (r *Runtime) superviseEngine(ctx context.Context) {
	k := r.engines()
	if !k.manage {
		return
	}
	delay, retry := k.fetchAfter, k.retryMin
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		if !k.needsFetch() {
			delay, retry = k.recheck, k.retryMin
			continue
		}
		r.logf("INFO", "engine: downloading sing-box %s", enginedl.Version)
		if err := r.fetchEngine(ctx, k.staged()); err != nil {
			if ctx.Err() != nil {
				return
			}
			r.logf("WARN", "engine: could not download sing-box %s — the tunnel keeps running on the current engine; next attempt in %s: %v", enginedl.Version, retry, err)
			delay = retry
			if retry *= 2; retry > k.retryMax {
				retry = k.retryMax
			}
			continue
		}
		r.logf("INFO", "engine: sing-box %s downloaded and verified; restarting the tunnel to switch to it", enginedl.Version)
		r.signalRestart()
		delay, retry = k.recheck, k.retryMin
	}
}

// fetchEngine downloads the pinned engine to dest through the proxy configured
// for updates. The release channel the install updates from is asked first: in a
// closed network it may be the only source that can be reached.
func (r *Runtime) fetchEngine(ctx context.Context, dest string) error {
	if r.obtainEngine != nil {
		return r.obtainEngine(ctx, dest)
	}
	cfg := r.lenientConfig()
	client, err := r.buildUpdateClient(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, engineFetchTimeout)
	defer cancel()
	return enginedl.Obtain(ctx, client, dest, enginedl.Release{Endpoint: cfg.Update.Endpoint, Channel: cfg.Update.Channel})
}

func firstLine(err error) string {
	s := strings.TrimSpace(err.Error())
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}
