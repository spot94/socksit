//go:build windows

// Package service hosts SocksIt as a Windows service and orchestrates the
// runtime: reconcile -> load config -> generate+check config.json -> supervise
// the engine, while serving the IPC control channel and healing on
// network/config changes. See plan U3.
package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"gopkg.in/yaml.v3"

	"socksit/internal/audit"
	"socksit/internal/config"
	"socksit/internal/engine"
	"socksit/internal/ipc"
	"socksit/internal/logfile"
	"socksit/internal/netstate"
	"socksit/internal/singbox"
	"socksit/internal/updates"
)

// credentialEntropy salts the DPAPI blob (defense in depth; see KTD7).
const credentialEntropy = "socksit-credentials-v1"

// Log rotation thresholds. socksit.log captures the whole engine output for an
// always-on service, so it is capped tightly; audit.log grows slowly but must
// keep a long trail (SEC-3), so it rotates with generous retention.
const (
	runtimeLogMaxSize = 10 << 20 // 10 MiB per segment (~40 MiB with backups)
	runtimeLogBackups = 3
	auditLogMaxSize   = 5 << 20 // 5 MiB per segment (~55 MiB of audit history)
	auditLogBackups   = 10
)

// Runtime ties the components together. It runs identically under the SCM and
// in interactive/debug mode.
type Runtime struct {
	DataDir    string // %ProgramData%\SocksIt
	EnginePath string // sing-box.exe
	PipeName   string // IPC pipe (production: ipc.DefaultPipeName)
	Actor      string // audit actor (local username)
	Version    string // app version, reported to the update check

	underSCM bool // started by the SCM (set by Run in svc.go): the installed service is ours to configure

	// Test seams for superviseLoop, both unset in production. runEngine stands in
	// for the supervisor's Run, so a test can play an engine that is slow to stop
	// or never does; stopTimeout shortens engineStopTimeout so such a test does
	// not wait out the real bound.
	runEngine   func(ctx context.Context, sup *engine.Supervisor) error
	stopTimeout time.Duration

	// The fake-ip table was started afresh for a new engine line and Windows may
	// still hold addresses from the old one (see fakeiprenew_windows.go). Touched
	// by the supervise loop only. flushDNS stands in for the real flush in tests.
	dnsFlushPending bool
	flushDNS        func() error

	// The engine file itself: which version is in place, and getting the pinned
	// one there (see enginekeeper_windows.go). keeper is built on first use unless
	// a test brings its own; obtainEngine stands in for the download in tests.
	keeper       *engineKeeper
	keeperOnce   sync.Once
	obtainEngine func(ctx context.Context, dest string) error
	audit        *audit.Logger // set by Run; nil in tests that drive the loop directly

	enabled       atomic.Bool
	sup           atomic.Pointer[engine.Supervisor]
	restartCh     chan struct{}
	log           io.Writer
	lastUpdate    atomic.Pointer[updates.Result]
	lastConfig    atomic.Pointer[configFetchResult]
	vpnHosts      atomic.Value // string: VPN gateway names last exempted, so the log fires only on change
	vpnDNSApplied atomic.Value // string: split-DNS rules in the current engine config
	vpnDNSManual  atomic.Value // []string: configured OpenConnect suffix fallback
	egress        atomic.Value // egressPin: adapter the running config binds the SOCKS dial to
	egressHealth  atomic.Value // egressHealth: last verdict on whether that binding still works
	egressVia     atomic.Value // string: adapter that does reach the proxy, when the pinned one cannot
}

func (r *Runtime) configPath() string { return filepath.Join(r.DataDir, "socksit.yaml") }
func (r *Runtime) genPath() string    { return filepath.Join(r.DataDir, "config.json") }
func (r *Runtime) credsPath() string  { return filepath.Join(r.DataDir, "creds.dpapi") }

// Run executes the runtime until ctx is cancelled.
func (r *Runtime) Run(ctx context.Context) error {
	if r.log == nil {
		r.log = os.Stdout
	}
	r.enabled.Store(true)
	r.restartCh = make(chan struct{}, 1)

	if err := os.MkdirAll(r.DataDir, 0o755); err != nil {
		return fmt.Errorf("create data dir: %w", err)
	}
	ensureUserWritable(r.DataDir)
	// Mirror engine + service output to a log file (keeps the console for `run`).
	// safeMulti ignores per-writer errors, so a missing console (GUI-subsystem
	// service) never blocks the file write.
	if rot, err := logfile.NewRotator(filepath.Join(r.DataDir, "socksit.log"), runtimeLogMaxSize, runtimeLogBackups); err == nil {
		r.log = safeMulti{r.log, rot}
		defer rot.Close()
	}
	if r.ensureFirstRunConfig() {
		r.logf("INFO", "first run: created a default config at %s", r.configPath())
	}
	r.logf("INFO", "starting SocksIt %s (config %s, logs %s)", r.Version, r.configPath(), r.DataDir)
	r.logf("INFO", "edit settings via `socksit gui`, the tray icon, or the config file (changes apply automatically)")

	// A fatal runtime error ends the process so that the engine's job object
	// closes (see superviseLoop); the SCM has to bring the service back, and it
	// only does that if told to. Applied on every start, so installs that predate
	// the policy — and ones registered by the MSI, which does not declare it —
	// pick it up on their next run.
	if r.underSCM {
		if err := ensureRecovery(); err != nil {
			r.logf("WARN", "could not set the service recovery policy — after a fatal error the service will stay stopped until it is started by hand: %v", err)
		}
	}

	var auditW io.Writer = io.Discard
	if rot, err := logfile.NewRotator(filepath.Join(r.DataDir, "audit.log"), auditLogMaxSize, auditLogBackups); err == nil {
		auditW = rot
		defer rot.Close()
	}
	auditLog := audit.New(auditW)
	r.audit = auditLog

	if needs, detail, err := netstate.Reconcile(); err == nil && needs {
		r.logf("INFO", "reconcile: %s", detail)
		auditLog.Log("service", "reconciled stale network state", detail)
	}

	// Config hot-reload: editing socksit.yaml (or GUI Save) triggers a reload.
	if err := config.Watch(ctx, r.configPath(), 500*time.Millisecond, r.signalRestart); err != nil {
		r.logf("WARN", "config watch unavailable: %v", err)
	}
	// Network-change self-heal inside sing-box (auto_detect_interface) covers every
	// outbound EXCEPT the proxy one, which resolveProxyEgress pins to a named
	// adapter — so that one needs watching. Still no blanket "restart on route
	// change": that reacted to sing-box's own auto_route edits and churned (U6).
	// See egress_windows.go for the comparison that keeps it quiet.
	go r.superviseProxyEgress(ctx)
	go r.superviseOpenConnectDNS(ctx)

	// IPC control server. Its DACL must grant whoever is logged in, so it is
	// rebound when the interactive user appears or changes (see superviseControlPipe).
	srv := ipc.NewServer(r, auditLog, r.Actor)
	if err := srv.Rebind(r.PipeName, ipc.BuildSDDL(r.interactiveUserSID())); err != nil {
		return fmt.Errorf("could not create the control pipe %s — this needs the installed service (LocalSystem) or an elevated (Administrator) console: %w", r.PipeName, err)
	}
	go srv.Serve(ctx)
	go r.superviseControlPipe(ctx, srv)
	defer srv.Close()

	// Keep a tray alive in the interactive session for as long as the service
	// runs (tray presence is bound to the service — see traykeeper_windows.go).
	go r.superviseTray(ctx)

	// Periodic update checks (notify-only; see update_windows.go).
	go r.superviseUpdates(ctx)

	// Managed-config feed: fetch on start + on interval (see configsource_windows.go).
	go r.superviseConfigSource(ctx)

	// Bring the engine to the version this build is made for, when an update
	// replaced socksit.exe alone (see enginekeeper_windows.go).
	go r.superviseEngine(ctx)

	return r.superviseLoop(ctx)
}

// pipeRebindInterval is how often the control pipe DACL is re-checked against
// the interactive user.
const pipeRebindInterval = 5 * time.Second

// systemSID is LocalSystem. Granting it on the control pipe is pointless (it
// already has full access) and, worse, hides the fact that no real user was
// granted — which is exactly how the panel ended up usable only when elevated.
const systemSID = "S-1-5-18"

// interactiveUserSID is the SID to grant read/write on the control pipe: the user
// of the active console session. It returns "" when nobody is logged in yet — at
// boot the service starts before logon, so the pipe is briefly limited to
// SYSTEM+Administrators and superviseControlPipe rebinds it once a user appears.
//
// In an interactive dev run (`socksit run`) the process user IS the operator, so
// fall back to it — but never to SYSTEM: that used to happen silently under the
// SCM and locked the unelevated panel out of its own service for the whole uptime.
func (r *Runtime) interactiveUserSID() string {
	if sid, err := ipc.ResolveConsoleUserSID(); err == nil {
		return sid
	}
	if sid, err := ipc.CurrentUserSID(); err == nil && sid != systemSID {
		return sid
	}
	return ""
}

// superviseControlPipe keeps the pipe DACL in step with whoever is logged in:
// it rebinds on first logon, on fast user switching and after a session change.
func (r *Runtime) superviseControlPipe(ctx context.Context, srv *ipc.Server) {
	bound := r.interactiveUserSID()
	if bound == "" {
		r.logf("INFO", "no interactive user yet — control pipe limited to SYSTEM+Administrators until someone logs in")
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(pipeRebindInterval):
		}
		sid := r.interactiveUserSID()
		if sid == bound {
			continue
		}
		if err := srv.Rebind(r.PipeName, ipc.BuildSDDL(sid)); err != nil {
			r.logf("WARN", "could not rebind the control pipe for the interactive user: %v", err)
			continue
		}
		bound = sid
		if sid == "" {
			r.logf("INFO", "interactive user signed out — control pipe limited to SYSTEM+Administrators")
		} else {
			r.logf("INFO", "control pipe rebound to grant the interactive user (%s)", sid)
		}
	}
}

// superviseLoop (re)generates the engine config and supervises it, restarting
// on reload/heal signals and honoring the enabled flag.
func (r *Runtime) superviseLoop(ctx context.Context) error {
	// stuck is the previous engine's exit signal when that engine was cancelled
	// but had not gone by the time we stopped waiting for it. Nothing past the
	// check below runs while it is set: route selection is wrong with the old TUN
	// still up, and a second engine must never start against it.
	var stuck <-chan struct{}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if !r.enabled.Load() {
			// Proxying disabled: idle until re-enabled or shutdown.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-r.restartCh:
				continue
			}
		}
		if stuck != nil {
			// A slow teardown usually finishes during the pause or the first wait;
			// this is its second and last chance. Returning ends the process, which
			// closes the engine's job object and kills it for certain, and the SCM
			// then starts a clean service (see ensureRecovery).
			if !r.awaitEngineStop(stuck) {
				return errors.New("engine did not stop; refusing to start a second TUN")
			}
			stuck = nil
		}

		cfg, err := r.effectiveConfig()
		if err != nil {
			r.logf("WARN", "waiting for a valid config at %s — %v (set proxy.address and add apps; changes apply automatically)", r.configPath(), err)
			if !r.waitRestart(ctx) {
				return ctx.Err()
			}
			continue
		}
		// A managed config may legitimately have no proxy yet: a bootstrap preset
		// carries only the feed URL and the real settings arrive seconds later.
		// Generating an engine config with an empty SOCKS server would crash-loop
		// sing-box, so hold here the same way an invalid config is held — the fetch
		// runs on its own goroutine and signals a restart once it lands.
		if strings.TrimSpace(cfg.Proxy.Address) == "" {
			r.logf("INFO", "no proxy address yet — waiting for the managed config from %s (the tunnel stays down until it arrives)", cfg.ConfigSource.URL)
			if !r.waitRestart(ctx) {
				return ctx.Err()
			}
			continue
		}
		// Capture the override BEFORE resolving: afterwards proxy.interface holds
		// either the operator's value or ours, and the two must not be confused.
		userPinnedIface := strings.TrimSpace(cfg.Proxy.Interface) != ""
		r.resolveProxyEgress(cfg) // pin the SOCKS dial to the adapter that reaches the proxy (VPN-safe)
		r.egress.Store(newEgressPin(cfg, userPinnedIface))
		// Persist engine state (notably the fake-ip table) next to the config, so a
		// restart does not strand apps holding an address minted by the previous run.
		cfg.CachePath = filepath.Join(r.DataDir, "cache.db")
		r.applyVPNGatewayExemptions(cfg)
		r.applyOpenConnectDNS(cfg)
		r.invalidateFakeIPCache(cfg)
		// Which engine runs next, and so which schema the config is written in.
		// This is also the one place a downloaded engine is moved into place:
		// nothing is running here.
		keeper := r.engines()
		cfg.EngineVersion, err = keeper.settle(cfg)
		if err != nil {
			r.logf("ERROR", "%v", err)
			if !r.waitRestart(ctx) {
				return ctx.Err()
			}
			continue
		}
		r.renewFakeIPTableForNewEngine(cfg)
		js, err := singbox.GenerateJSON(cfg)
		if err == nil {
			err = os.WriteFile(r.genPath(), js, 0o600)
		}
		if err == nil {
			err = keeper.check(r.EnginePath, js)
		}
		if err != nil {
			r.logf("ERROR", "generate/check failed (keeping previous, holding): %v", err)
			if !r.waitRestart(ctx) {
				return ctx.Err()
			}
			continue
		}
		r.vpnDNSApplied.Store(vpnDNSKey(cfg.VPNDNSRoutes))
		r.vpnDNSManual.Store(append([]string(nil), cfg.DNS.OpenConnectDomains...))

		sup := engine.New(engine.Options{
			EnginePath: r.EnginePath,
			ConfigPath: r.genPath(),
			ReadyAddr:  cfg.Control.ClashAPI,
			// Name the app behind the engine's connection errors (see engineLogAnnotator).
			Stdout: newEngineLogAnnotator(r.log, cfg.Control.ClashAPI),
		})
		r.sup.Store(sup)

		childCtx, cancel := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { _ = r.startEngine(childCtx, sup); close(done) }()

		// A freshly replaced engine is on trial: the one it replaced is kept until
		// this one has been seen running for a while.
		var trial <-chan time.Time
		if keeper.onTrial() {
			trial = time.After(keeper.trial)
		}
		// After a renewed fake-ip table, Windows is made to forget the old
		// addresses once this engine is there to hand out the new ones.
		var forget <-chan time.Time
		if r.dnsFlushPending {
			forget = time.After(dnsFlushPoll)
		}

	supervising:
		for {
			select {
			case <-trial:
				if keeper.healthy(sup) {
					keeper.confirm()
					trial = nil
				} else {
					trial = time.After(keeper.trial)
				}
			case <-forget:
				if keeper.healthy(sup) {
					r.dnsFlushPending, forget = false, nil
					r.flushDNSCache()
				} else {
					forget = time.After(dnsFlushPoll)
				}
			case <-ctx.Done():
				cancel()
				r.awaitEngineStop(done)
				r.sup.Store(nil)
				return ctx.Err()
			case <-r.restartCh:
				// A bad YAML edit or a failed sing-box check must leave the running
				// tunnel alone; a pause must not (see reloadGate). Decide before
				// cancelling the current supervisor.
				if err := r.reloadGate(); err != nil {
					r.logf("ERROR", "reload rejected; keeping the running engine: %v", err)
					continue supervising
				}
				cancel()
				if !r.awaitEngineStop(done) {
					// Not a reason to give up on the whole service yet. A pause starts
					// nothing, so there is no second TUN to refuse; a reload gets one
					// more wait at the top of the loop before the process is ended.
					stuck = done
				}
				r.sup.Store(nil)
				break supervising // regenerate with the checked config, or idle if paused
			case <-done:
				// Supervisor gave up (crash-loop). If the engine was a new one on
				// trial, go back to the one that worked and start again at once.
				// Otherwise wait for a restart signal.
				cancel()
				r.sup.Store(nil)
				if keeper.rollback("it kept exiting right after start") {
					break supervising
				}
				if !r.waitRestart(ctx) {
					return ctx.Err()
				}
				break supervising
			}
		}
	}
}

// reloadGate decides whether a restart signal may take the running engine down.
// A reload is gated on the candidate: a config that cannot replace the running
// one must not cost the user a working tunnel. A pause is not. Turning proxying
// off is a request to drop the tunnel, and a broken file on disk is no reason to
// keep proxying behind a status that says "disabled".
func (r *Runtime) reloadGate() error {
	if !r.enabled.Load() {
		return nil
	}
	return r.preflightConfig()
}

// preflightConfig checks the candidate while the current engine still runs.
// Final egress selection still happens after stopping the old TUN because the
// active TUN changes Windows route choice, but schema/check failures are caught
// without interrupting a working tunnel.
func (r *Runtime) preflightConfig() error {
	before, err := os.ReadFile(r.configPath())
	if err != nil {
		return err
	}
	cfg, err := r.effectiveConfig()
	if err != nil {
		return err
	}
	if strings.TrimSpace(cfg.Proxy.Address) == "" {
		return errors.New("proxy address is empty")
	}
	cfg.CachePath = filepath.Join(r.DataDir, "cache.db")
	// Checked against the engine the next run will use, in that engine's schema:
	// the live one, or a downloaded one that is waiting to replace it.
	if err := r.engines().validate(cfg); err != nil {
		return err
	}
	after, err := os.ReadFile(r.configPath())
	if err != nil {
		return err
	}
	if !bytes.Equal(before, after) {
		return errors.New("configuration changed during validation; retrying the newest change")
	}
	return nil
}

// engineStopTimeout bounds one wait for the engine to stop after cancelling it.
// superviseLoop waits twice before a start (see stuck there); if the engine is
// still up after that, the runtime ends rather than starting a second engine
// against the same TUN. On service exit the job closes with it.
const engineStopTimeout = 8 * time.Second

// startEngine runs one engine until ctx is cancelled and the engine has gone.
func (r *Runtime) startEngine(ctx context.Context, sup *engine.Supervisor) error {
	if r.runEngine != nil {
		return r.runEngine(ctx, sup)
	}
	return sup.Run(ctx)
}

// awaitEngineStop waits for the supervisor goroutine to finish with a bound.
func (r *Runtime) awaitEngineStop(done <-chan struct{}) bool {
	timeout := engineStopTimeout
	if r.stopTimeout > 0 {
		timeout = r.stopTimeout
	}
	select {
	case <-done:
		return true
	case <-time.After(timeout):
		r.logf("ERROR", "engine did not stop within %s after cancel", timeout)
		return false
	}
}

func (r *Runtime) waitRestart(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-r.restartCh:
		return true
	}
}

func (r *Runtime) signalRestart() {
	select {
	case r.restartCh <- struct{}{}:
	default: // a restart is already pending
	}
}

// effectiveConfig loads the YAML and injects stored credentials (kept out of the
// YAML — only in the DPAPI blob).
func (r *Runtime) effectiveConfig() (*config.Config, error) {
	cfg, err := config.Load(r.configPath())
	if err != nil {
		return nil, err
	}
	// If the config left managed mode (url cleared) but channel remnants remain
	// — e.g. the file was edited directly — normalize it once and persist the
	// creds-free file (before injecting credentials, so they never hit the YAML).
	if cfg.DemoteIfUnmanaged() {
		if b, mErr := yaml.Marshal(cfg); mErr == nil {
			_ = os.WriteFile(r.configPath(), b, 0o600)
		}
	}
	if u, p, ok := r.loadCreds(); ok {
		cfg.Proxy.Username, cfg.Proxy.Password = u, p
		if err := cfg.Validate(); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// invalidateFakeIPCache drops the persisted engine cache when the fake-ip range
// changes. The cache keeps domain->fake-ip mappings (store_fakeip), and the
// engine loads it without checking them against the configured range: addresses
// minted from the previous range would keep being served even though nothing
// routes them into the TUN any more. That black-holes exactly the apps the range
// change is meant to fix, and survives restarting them — so clear it instead.
func (r *Runtime) invalidateFakeIPCache(cfg *config.Config) {
	prev := r.previousFakeIPRange()
	now := strings.TrimSpace(cfg.DNS.FakeIPv4)
	if prev == "" || prev == now {
		return
	}
	if err := os.Remove(cfg.CachePath); err == nil || os.IsNotExist(err) {
		r.logf("INFO", "fake-ip range changed %s -> %s: cleared the engine cache so stale mappings are not served", prev, now)
	}
}

// previousFakeIPRange reports the fake-ip range of the previously generated
// engine config, or "" when there is none to compare against.
func (r *Runtime) previousFakeIPRange() string {
	b, err := os.ReadFile(r.genPath())
	if err != nil {
		return ""
	}
	var prev singbox.Config
	if json.Unmarshal(b, &prev) != nil || prev.DNS == nil {
		return ""
	}
	for _, srv := range prev.DNS.Servers {
		if srv.Type == "fakeip" {
			return strings.TrimSpace(srv.Inet4Range)
		}
	}
	return ""
}

// resolveProxyEgress pins proxy.interface (in memory, for this generation only)
// to the local adapter that actually reaches the SOCKS server. Without it,
// sing-box's auto_detect_interface binds the proxy dial to the physical default
// interface, so a proxy reachable only via a split-tunnel VPN (e.g. Cisco
// AnyConnect) times out. No-op if the user pinned proxy.interface, or the proxy is
// a domain (only IP proxies are auto-resolved). Re-runs on every (re)start, so a
// VPN connected before start/apply is picked up automatically.
func (r *Runtime) resolveProxyEgress(cfg *config.Config) {
	if strings.TrimSpace(cfg.Proxy.Interface) != "" {
		return // explicit user override wins
	}
	if net.ParseIP(strings.TrimSpace(cfg.Proxy.Address)) == nil {
		return // domain proxy: can't route-resolve a name here, leave to auto_detect
	}
	if name := interfaceForDest(cfg.Proxy.Address, cfg.Proxy.Port); name != "" {
		cfg.Proxy.Interface = name
		r.logf("INFO", "proxy %s:%d reached via interface %q — binding the SOCKS dial to it", cfg.Proxy.Address, cfg.Proxy.Port, name)
	}
}

// interfaceForDest returns the name of the local interface the OS would use to
// reach host:port, honouring the routing table (so a more-specific VPN route wins
// over SocksIt's own default-into-TUN). The UDP "connect" sends no packets — it
// only makes the OS choose a source address, which we map back to an interface.
func interfaceForDest(host string, port int) string {
	conn, err := net.Dial("udp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return ""
	}
	defer conn.Close()
	ua, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || ua.IP == nil || ua.IP.IsUnspecified() {
		return ""
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for _, ifc := range ifaces {
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.Equal(ua.IP) {
				return ifc.Name
			}
		}
	}
	return ""
}

type creds struct {
	User string `json:"user"`
	Pass string `json:"pass"`
}

func (r *Runtime) loadCreds() (user, pass string, ok bool) {
	blob, err := secretStore().LoadFrom(r.credsPath())
	if err != nil {
		return "", "", false
	}
	var c creds
	if json.Unmarshal([]byte(blob), &c) != nil {
		return "", "", false
	}
	return c.User, c.Pass, true
}

// ensureFirstRunConfig writes a default config if none exists. Returns true if
// it created the file.
func (r *Runtime) ensureFirstRunConfig() bool {
	if _, err := os.Stat(r.configPath()); err == nil {
		return false
	}
	// Write the full built-in default (single source of truth) so the file is
	// complete and correct out of the box — including the update endpoint, which a
	// minimal template used to omit, leaving new users unable to update.
	header := []byte("# SocksIt — set proxy.address and add apps, then save.\n" +
		"# Easiest: run `socksit gui`. Changes apply automatically.\n")
	body, err := yaml.Marshal(config.Default())
	if err != nil {
		return false
	}
	return os.WriteFile(r.configPath(), append(header, body...), 0o600) == nil
}

// ensureUserWritable grants interactive users Modify on the data dir so the
// user-session GUI can save socksit.yaml directly while the service is stopped.
// Secrets stay safe: creds.dpapi is DPAPI-encrypted and only SYSTEM can decrypt
// it. Best-effort (ignored if icacls is unavailable). BUILTIN\Users = S-1-5-32-545;
// (OI)(CI) so new files inherit the grant, M = Modify.
func ensureUserWritable(dir string) {
	_ = exec.Command("icacls", dir, "/grant", "*S-1-5-32-545:(OI)(CI)M", "/C", "/Q").Run()
}

// logf writes one timestamped, levelled line to the runtime log so SocksIt's own
// messages share a single parseable shape — "2006-01-02 15:04:05 LEVEL message"
// — alongside the engine's own formatted output. level is a short tag such as
// INFO, WARN or ERROR. Each call is a single Write, so lines never interleave.
func (r *Runtime) logf(level, format string, args ...any) {
	if r.log == nil {
		return
	}
	fmt.Fprintf(r.log, "%s %-5s %s\n", time.Now().Format("2006-01-02 15:04:05"), level, fmt.Sprintf(format, args...))
}

// safeMulti writes to every writer, ignoring individual errors so one dead sink
// (e.g. an absent console in the GUI-subsystem service) never blocks the others.
type safeMulti []io.Writer

func (m safeMulti) Write(p []byte) (int, error) {
	for _, w := range m {
		if w != nil {
			_, _ = w.Write(p)
		}
	}
	return len(p), nil
}

// --- ipc.Handler implementation ---

func (r *Runtime) Status() (any, error) {
	state := "disabled"
	pid := 0
	if r.enabled.Load() {
		if s := r.sup.Load(); s != nil {
			state = s.State().String()
			pid = s.CurrentPID()
		}
	}
	m := map[string]any{"enabled": r.enabled.Load(), "state": state, "pid": pid, "version": r.Version}
	// The engine actually in place, which after an in-place update is for a while
	// not the one this build is made for.
	r.engines().status(m)
	// Whether SOCKS credentials are stored (drives the panel's "Authentication"
	// checkbox). Only the service (SYSTEM) can read the DPAPI blob.
	if u, _, ok := r.loadCreds(); ok && strings.TrimSpace(u) != "" {
		m["has_creds"] = true
	}
	// Add a config summary for the UI. This is read-only display data and never
	// includes secrets (credentials live only in the DPAPI blob, not the YAML).
	if b, err := os.ReadFile(r.configPath()); err == nil {
		c := config.ParseLenient(b)
		proxy := strings.TrimSpace(c.Proxy.Address)
		if proxy == "" {
			proxy = "(not set)"
		} else {
			proxy = net.JoinHostPort(proxy, strconv.Itoa(c.Proxy.Port))
		}
		m["proxy"] = proxy
		m["apps"] = len(c.Apps)
		m["mode"] = c.Mode
		m["kill_switch"] = c.KillSwitchOn()
		// Names kept off fake-ip because another VPN client on this machine needs
		// them (see applyVPNGatewayExemptions). Reported so the exemption is
		// visible in diagnostics instead of being invisible magic.
		if v, _ := r.vpnHosts.Load().(string); v != "" {
			m["vpn_gateways_direct"] = v
		}
		// The adapter the SOCKS dial is bound to, plus the last verdict on whether it
		// still reaches the proxy. When it does not, every proxied app is dead while
		// every check that dials without the binding still passes — so this has to be
		// reported, not just acted on. The verdict is cached by superviseProxyEgress;
		// status polling must not dial anything.
		if p, _ := r.egress.Load().(egressPin); p.iface != "" {
			m["proxy_iface"] = p.iface
			if h, _ := r.egressHealth.Load().(egressHealth); h != egressUnknown {
				m["proxy_egress"] = string(h)
				if via, _ := r.egressVia.Load().(string); via != "" && h == egressStale {
					m["proxy_egress_via"] = via
				}
			}
		}
		// Surface an available update so the tray can notify. Only in notify mode:
		// auto installs it itself, so there is nothing for the user to act on.
		if res := r.lastUpdate.Load(); res != nil && res.HasUpdate && strings.EqualFold(c.Update.Mode, config.UpdateNotify) {
			m["update_available"] = res.Available
		}
	}
	return m, nil
}

func (r *Runtime) GetConfig() (string, error) {
	b, err := os.ReadFile(r.configPath())
	return string(b), err
}

func (r *Runtime) SetConfig(yamlText string) error {
	cfg, err := config.Parse([]byte(yamlText))
	if err != nil {
		return err // reject invalid edits without touching the running config
	}
	// Clearing config_source.url in an edit means "go local": drop channel
	// remnants and unlock server-forced toggles before persisting.
	out := []byte(yamlText)
	if cfg.DemoteIfUnmanaged() {
		if b, mErr := yaml.Marshal(cfg); mErr == nil {
			out = b
		}
	}
	if err := os.WriteFile(r.configPath(), out, 0o600); err != nil {
		return err
	}
	r.signalRestart()
	return nil
}

func (r *Runtime) SetCredentials(user, pass string) error {
	if user == "" && pass == "" {
		// Empty means "clear the stored credentials" (auth turned off in the panel).
		// No-op — and no restart — if there was nothing stored.
		if _, err := os.Stat(r.credsPath()); err == nil {
			_ = os.Remove(r.credsPath())
			r.signalRestart()
		}
		return nil
	}
	// The panel deliberately leaves stored values blank when opening Settings.
	// A user changing just one field must keep the other half of the pair.
	if user == "" || pass == "" {
		oldUser, oldPass, ok := r.loadCreds()
		if !ok || oldUser == "" || oldPass == "" {
			return errors.New("proxy: enter both username and password when setting credentials for the first time")
		}
		if user == "" {
			user = oldUser
		}
		if pass == "" {
			pass = oldPass
		}
	}
	b, _ := json.Marshal(creds{User: user, Pass: pass})
	if err := secretStore().SaveTo(r.credsPath(), string(b)); err != nil {
		return err
	}
	r.signalRestart()
	return nil
}

func (r *Runtime) Toggle(on bool) error {
	r.enabled.Store(on)
	r.signalRestart()
	return nil
}

func (r *Runtime) Reload() error {
	r.signalRestart()
	return nil
}

// Stats proxies the engine's Clash API connection list.
func (r *Runtime) Stats() (any, error) {
	cfg, err := config.Load(r.configPath())
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Get("http://" + cfg.Control.ClashAPI + "/connections")
	if err != nil {
		return nil, fmt.Errorf("engine not reachable: %w", err)
	}
	defer resp.Body.Close()
	var data json.RawMessage
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return nil, err
	}
	return data, nil
}
