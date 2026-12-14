//go:build windows

package service

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"socksit/internal/config"
	"socksit/internal/engine"
	"socksit/internal/enginedl"
)

// No sing-box is involved in these tests. An "engine" is a small text file, and
// the keeper's two seams — what version is this file, does it take this config —
// read it the way the real ones would behave:
//
//	fakeOld      a working engine of the previous release. Like the real 1.13, it
//	             refuses a config that carries the 1.14-only dns_mode.
//	fakePinned   the release this build is made for.
//	fakeRefuses  reports the pinned version but takes no config at all: a release
//	             that is broken for this machine in a way `check` can see.
//	fakeCrashes  reports the pinned version and accepts the config, but the
//	             test's engine runner exits at once when asked to run it.
const (
	// The last 1.13: never the pinned version, whatever the pin is bumped to.
	oldEngineVersion = "1.13.21"

	fakeOld     = "sing-box " + oldEngineVersion + "\n"
	fakePinned  = "sing-box pinned\n"
	fakeRefuses = "sing-box pinned, refuses configs\n"
	fakeCrashes = "sing-box pinned, exits at start\n"
	fakeGarbage = "not an engine\n"
)

// readFake reads a fake engine. The files are named like executables and have
// just been written, which is exactly what an antivirus opens for a moment; a
// read that fails for any reason other than "no such file" is tried again.
func readFake(path string) ([]byte, error) {
	var b []byte
	var err error
	for i := 0; i < 40; i++ {
		if b, err = os.ReadFile(path); err == nil || os.IsNotExist(err) {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	return b, err
}

func fakeInspect(_ context.Context, path string) enginedl.Info {
	b, err := readFake(path)
	if err != nil || len(b) == 0 {
		return enginedl.Info{Kind: enginedl.Missing}
	}
	line := strings.TrimSpace(string(b))
	switch {
	case strings.HasPrefix(line, "sing-box pinned"):
		return enginedl.Info{Kind: enginedl.Pinned, Version: enginedl.Version}
	case strings.HasPrefix(line, "sing-box "):
		return enginedl.Info{Kind: enginedl.Other, Version: strings.TrimPrefix(line, "sing-box ")}
	}
	return enginedl.Info{Kind: enginedl.Broken}
}

// syncLog collects the runtime log so a test can wait for a line.
type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *syncLog) await(t *testing.T, substr string) {
	t.Helper()
	deadline := time.Now().Add(loopEventTimeout)
	for time.Now().Before(deadline) {
		if strings.Contains(l.String(), substr) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in the log:\n%s", substr, l.String())
}

// keeperRig is an install directory with a keeper over it.
type keeperRig struct {
	t   *testing.T
	k   *engineKeeper
	r   *Runtime
	log *syncLog

	mu        sync.Mutex
	audits    []string
	clock     time.Time
	refuseAll bool     // every engine refuses the config: the config is what is wrong
	checked   []string // which file each config check ran against
	silent    int      // how many times more the live engine gives no answer
	looks     int      // how many times the live engine was asked
}

// inspect is fakeInspect, except that the live engine can be made to give no
// answer for a while — a file an antivirus is holding.
func (rig *keeperRig) inspect(ctx context.Context, path string) enginedl.Info {
	if path == rig.k.live {
		rig.mu.Lock()
		rig.looks++
		silent := rig.silent > 0
		if silent {
			rig.silent--
		}
		rig.mu.Unlock()
		if silent {
			return enginedl.Info{Kind: enginedl.Broken}
		}
	}
	return fakeInspect(ctx, path)
}

// newKeeperRig builds a keeper that manages the engine, as the installed service
// does. live is the content of sing-box.exe ("" for none).
func newKeeperRig(t *testing.T, live string) *keeperRig {
	t.Helper()
	dir := t.TempDir()
	rig := &keeperRig{t: t, log: &syncLog{}, clock: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)}
	rig.r = &Runtime{
		DataDir:    t.TempDir(),
		EnginePath: filepath.Join(dir, "sing-box.exe"),
		Version:    "9.9.9",
		restartCh:  make(chan struct{}, 1),
		log:        rig.log,
	}
	rig.k = &engineKeeper{
		live:    rig.r.EnginePath,
		dataDir: rig.r.DataDir,
		app:     rig.r.Version,
		manage:  true,
		check:   rig.check,
		inspect: rig.inspect,
		healthy: func(*engine.Supervisor) bool { return true },
		logf:    rig.r.logf,
		audit: func(action, object string) {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			rig.audits = append(rig.audits, action+" → "+object)
		},
		now: func() time.Time {
			rig.mu.Lock()
			defer rig.mu.Unlock()
			return rig.clock
		},
		fetchAfter: 10 * time.Millisecond,
		retryMin:   10 * time.Millisecond,
		retryMax:   40 * time.Millisecond,
		recheck:    10 * time.Millisecond,
		trial:      30 * time.Millisecond,
		lookAgain:  time.Millisecond,
	}
	rig.r.keeper = rig.k
	if live != "" {
		rig.put(rig.k.live, live)
	}
	return rig
}

func (rig *keeperRig) check(enginePath string, js []byte) error {
	rig.mu.Lock()
	rig.checked = append(rig.checked, filepath.Base(enginePath))
	refuseAll := rig.refuseAll
	rig.mu.Unlock()

	b, err := readFake(enginePath)
	if err != nil {
		return err
	}
	switch engineFile := string(b); {
	case refuseAll:
		return errors.New("sing-box check failed: the config is wrong")
	case engineFile == fakeRefuses:
		return errors.New("sing-box check failed: this engine takes nothing\nsecond line")
	case engineFile == fakeOld && bytes.Contains(js, []byte(`"dns_mode"`)):
		return errors.New(`sing-box check failed: json: unknown field "dns_mode"`)
	case engineFile == fakeGarbage:
		return errors.New("not a valid Win32 application")
	}
	return nil
}

func (rig *keeperRig) put(path, content string) {
	rig.t.Helper()
	// Written through a rename, as the downloader does it.
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o755); err != nil {
		rig.t.Fatal(err)
	}
	if err := renameWithRetry(tmp, path); err != nil {
		rig.t.Fatal(err)
	}
}

func (rig *keeperRig) file(path string) string {
	b, err := readFake(path)
	if err != nil {
		return ""
	}
	return string(b)
}

// want asserts what is in the three engine slots ("" for no file).
func (rig *keeperRig) want(live, staged, backup string) {
	rig.t.Helper()
	for _, slot := range []struct{ name, path, want string }{
		{"sing-box.exe", rig.k.live, live},
		{"sing-box.exe.new", rig.k.staged(), staged},
		{"sing-box.exe.old", rig.k.backup(), backup},
	} {
		if got := rig.file(slot.path); got != slot.want {
			rig.t.Errorf("%s holds %q, want %q", slot.name, strings.TrimSpace(got), strings.TrimSpace(slot.want))
		}
	}
}

func (rig *keeperRig) audited() string {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	return strings.Join(rig.audits, "\n")
}

func (rig *keeperRig) advance(d time.Duration) {
	rig.mu.Lock()
	defer rig.mu.Unlock()
	rig.clock = rig.clock.Add(d)
}

func (rig *keeperRig) cfg() *config.Config {
	rig.t.Helper()
	c, err := config.Parse([]byte(loopConfig))
	if err != nil {
		rig.t.Fatal(err)
	}
	return c
}

// settle returns the engine version the config must be generated for.
func (rig *keeperRig) settle() string {
	rig.t.Helper()
	v, err := rig.k.settle(rig.cfg())
	if err != nil {
		rig.t.Fatalf("settle: %v", err)
	}
	return v
}

// An update that replaced socksit.exe alone leaves the previous release's engine
// in place. The tunnel must come up on it at once, with a config it understands,
// and the pinned engine must be wanted.
func TestOlderEngineIsRunInItsOwnFormatWhileThePinnedOneIsWanted(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)

	if v := rig.settle(); v != oldEngineVersion {
		t.Errorf("config is to be generated for %q, want %q", v, oldEngineVersion)
	}
	rig.want(fakeOld, "", "")
	if !rig.k.needsFetch() {
		t.Error("the pinned engine is not wanted although another version is in place")
	}
	if rig.k.onTrial() {
		t.Error("an engine that replaced nothing is on trial")
	}
	if err := rig.k.validate(rig.cfg()); err != nil {
		t.Errorf("a reload was refused on the older engine: %v", err)
	}
	if !strings.Contains(rig.log.String(), "the tunnel starts on the current engine") {
		t.Errorf("the log does not explain the older engine:\n%s", rig.log.String())
	}

	// Said once, not on every reload.
	rig.settle()
	if n := strings.Count(rig.log.String(), "the tunnel starts on the current engine"); n != 1 {
		t.Errorf("the older engine was reported %d times, want once", n)
	}
}

func TestStagedEngineReplacesTheLiveOneAndKeepsItForTheTrial(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.settle()
	rig.put(rig.k.staged(), fakePinned)

	if rig.k.needsFetch() {
		t.Error("a second download is wanted while a staged engine waits")
	}
	if v := rig.settle(); v != "" {
		t.Errorf("config is to be generated for %q, want the pinned engine", v)
	}
	rig.want(fakePinned, "", fakeOld)
	if !rig.k.onTrial() {
		t.Error("the new engine is not on trial")
	}
	if rig.k.needsFetch() {
		t.Error("the pinned engine is still wanted after it was put in place")
	}
	// SEC-3: who → what → on which object.
	if got, want := rig.audited(), "replaced the engine → sing-box "+oldEngineVersion+" → sing-box "+enginedl.Version+" ("+rig.k.live+")"; got != want {
		t.Errorf("audit:\n got %q\nwant %q", got, want)
	}

	rig.k.confirm()
	rig.want(fakePinned, "", "")
	if rig.k.onTrial() {
		t.Error("still on trial after the trial ended")
	}
	if rig.k.rollback("anything") {
		t.Error("rolled back with nothing to roll back to")
	}
	rig.want(fakePinned, "", "")
}

// The candidate is checked with the real config before anything is moved.
func TestStagedEngineIsCheckedBeforeItReplacesAnything(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), fakeRefuses)

	if v := rig.settle(); v != oldEngineVersion {
		t.Errorf("config is to be generated for %q, want %q", v, oldEngineVersion)
	}
	rig.want(fakeOld, "", "")
	if rig.k.onTrial() {
		t.Error("on trial although nothing was replaced")
	}
	if rig.k.needsFetch() {
		t.Error("an engine that was just rejected is downloaded again")
	}
	if got := rig.audited(); !strings.Contains(got, "rejected a downloaded engine → sing-box "+enginedl.Version) ||
		!strings.Contains(got, "this engine takes nothing") || strings.Contains(got, "second line") {
		t.Errorf("audit: %q", got)
	}
	if !strings.Contains(rig.log.String(), "staying on sing-box "+oldEngineVersion) {
		t.Errorf("the log does not say why the older engine stays:\n%s", rig.log.String())
	}
}

// When no engine takes the config, the config is what is wrong. That must not
// cost the download.
func TestConfigThatNoEngineTakesIsNotBlamedOnTheStagedEngine(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), fakePinned)
	rig.refuseAll = true

	rig.settle()
	rig.want(fakeOld, fakePinned, "")
	if err := rig.k.validate(rig.cfg()); err == nil {
		t.Error("a config no engine takes passed validation")
	}
	rig.want(fakeOld, fakePinned, "")
	if rig.audited() != "" {
		t.Errorf("something was audited: %q", rig.audited())
	}

	rig.mu.Lock()
	rig.refuseAll = false
	rig.mu.Unlock()
	rig.settle()
	rig.want(fakePinned, "", fakeOld)
}

// A reload is validated while the old engine still runs. An engine that would
// refuse the config is dropped there, so the tunnel never goes down for it.
func TestReloadValidatesAgainstTheEngineThatWillRun(t *testing.T) {
	t.Run("staged engine takes the config", func(t *testing.T) {
		rig := newKeeperRig(t, fakeOld)
		rig.put(rig.k.staged(), fakePinned)
		if err := rig.k.validate(rig.cfg()); err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(rig.checked, ","); got != "sing-box.exe.new" {
			t.Errorf("validated against %s, want the staged engine only", got)
		}
		rig.want(fakeOld, fakePinned, "") // validation moves nothing
	})
	t.Run("staged engine refuses it", func(t *testing.T) {
		rig := newKeeperRig(t, fakeOld)
		rig.put(rig.k.staged(), fakeRefuses)
		if err := rig.k.validate(rig.cfg()); err != nil {
			t.Fatalf("the reload was refused because of an engine that is not even in place: %v", err)
		}
		rig.want(fakeOld, "", "")
		if !strings.Contains(rig.audited(), "rejected a downloaded engine") {
			t.Errorf("audit: %q", rig.audited())
		}
	})
}

func TestRollbackPutsThePreviousEngineBack(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), fakeCrashes)
	rig.settle()
	rig.want(fakeCrashes, "", fakeOld)

	if !rig.k.rollback("it kept exiting right after start") {
		t.Fatal("no rollback although the previous engine was kept")
	}
	rig.want(fakeOld, "", "")
	if v := rig.settle(); v != oldEngineVersion {
		t.Errorf("config is to be generated for %q, want %q", v, oldEngineVersion)
	}
	want := "rolled back the engine → sing-box " + enginedl.Version + " → " + oldEngineVersion + " (" + rig.k.live + "): it kept exiting right after start"
	if got := rig.audited(); !strings.HasSuffix(got, want) {
		t.Errorf("audit:\n got %q\nwant suffix %q", got, want)
	}

	// The engine that failed is not fetched again on every start...
	if rig.k.needsFetch() {
		t.Error("the engine that was just rolled back is downloaded again")
	}
	// ...not even if a copy turns up next to the live one...
	rig.put(rig.k.staged(), fakeCrashes)
	rig.settle()
	rig.want(fakeOld, "", "")
	// ...but it gets another chance later,
	rig.advance(engineRejectFor + time.Minute)
	if !rig.k.needsFetch() {
		t.Error("the rolled-back engine is never tried again")
	}
}

// A rollback is on record for one build. The next SocksIt may generate a config
// the engine is happy with, and has to be allowed to try.
func TestRollbackIsForgottenByTheNextBuild(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), fakeCrashes)
	rig.settle()
	rig.k.rollback("it kept exiting right after start")
	if rig.k.needsFetch() {
		t.Fatal("precondition: the rollback is not on record")
	}

	rig.k.app = "9.9.10"
	if !rig.k.needsFetch() {
		t.Error("a new build does not try the engine an older build rolled back")
	}
}

// A new engine that cannot even be started is found out on the next start, by
// the same check that would find any broken file.
func TestUnusableNewEngineIsRolledBackOnStart(t *testing.T) {
	rig := newKeeperRig(t, fakeGarbage)
	rig.put(rig.k.backup(), fakeOld)

	if v := rig.settle(); v != oldEngineVersion {
		t.Errorf("config is to be generated for %q, want %q", v, oldEngineVersion)
	}
	rig.want(fakeOld, "", "")
	if !strings.Contains(rig.audited(), "rolled back the engine") {
		t.Errorf("audit: %q", rig.audited())
	}
}

// A new engine that does not answer once is not a broken engine: executables
// that were just written or renamed are what an antivirus picks up. Rolling a
// good engine back on that would cost a day on the old one.
func TestEngineThatIsSlowToAnswerIsNotRolledBack(t *testing.T) {
	rig := newKeeperRig(t, fakePinned)
	rig.put(rig.k.backup(), fakeOld)
	rig.silent = engineLooks - 1

	if v := rig.settle(); v != "" {
		t.Errorf("config is to be generated for %q, want the pinned engine", v)
	}
	rig.want(fakePinned, "", fakeOld)
	if rig.audited() != "" {
		t.Errorf("something was audited: %q", rig.audited())
	}
	if rig.looks != engineLooks {
		t.Errorf("the engine was asked %d times, want %d", rig.looks, engineLooks)
	}
}

// The engine that was just moved into place is not asked again at that moment:
// its verdict was reached under the staging name, on the same bytes.
func TestEngineJustMovedIntoPlaceIsNotAskedAgain(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.settle()
	rig.put(rig.k.staged(), fakePinned)
	rig.mu.Lock()
	rig.looks, rig.silent = 0, 100 // from here on the live file answers nobody
	rig.mu.Unlock()

	if v := rig.settle(); v != "" {
		t.Errorf("config is to be generated for %q, want the pinned engine", v)
	}
	rig.want(fakePinned, "", fakeOld)
	if strings.Contains(rig.audited(), "rolled back") {
		t.Errorf("a good engine was rolled back: %q", rig.audited())
	}
}

func TestNoEngineAtAllHoldsUntilOneArrives(t *testing.T) {
	rig := newKeeperRig(t, "")

	if _, err := rig.k.settle(rig.cfg()); err == nil || !strings.Contains(err.Error(), "is missing") {
		t.Fatalf("settle with no engine: %v, want an error saying it is missing", err)
	}
	if !rig.k.needsFetch() {
		t.Fatal("no engine in place and none wanted")
	}

	rig.put(rig.k.staged(), fakePinned)
	if v := rig.settle(); v != "" {
		t.Errorf("config is to be generated for %q, want the pinned engine", v)
	}
	rig.want(fakePinned, "", "")
	if rig.k.onTrial() {
		t.Error("on trial with nothing to go back to")
	}
	if got, want := rig.audited(), "replaced the engine → no usable engine → sing-box "+enginedl.Version+" ("+rig.k.live+")"; got != want {
		t.Errorf("audit:\n got %q\nwant %q", got, want)
	}
}

// Leaving a rolled-back engine alone is a courtesy to a tunnel that works. With
// no engine there is no tunnel, and nothing to protect.
func TestNoEngineAtAllOverridesARollbackOnRecord(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), fakeCrashes)
	rig.settle()
	rig.k.rollback("it kept exiting right after start")

	if err := os.Remove(rig.k.live); err != nil {
		t.Fatal(err)
	}
	if !rig.k.needsFetch() {
		t.Fatal("no engine in place, and the pinned one is still left alone")
	}
	rig.put(rig.k.staged(), fakeCrashes)
	rig.settle()
	rig.want(fakeCrashes, "", "")
}

// A staged file that cannot be read yet may be in an antivirus's hands. It is
// neither run nor thrown away.
func TestUnreadableStagedEngineIsLeftForLater(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), fakeGarbage)

	if v := rig.settle(); v != oldEngineVersion {
		t.Errorf("config is to be generated for %q, want %q", v, oldEngineVersion)
	}
	rig.want(fakeOld, fakeGarbage, "")
	if !rig.k.needsFetch() {
		t.Error("a staged file that is not an engine stops the download")
	}
}

// A file staged by another build is for another engine.
func TestStagedEngineOfAnotherVersionIsDiscarded(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.put(rig.k.staged(), "sing-box 1.12.0\n")
	rig.settle()
	rig.want(fakeOld, "", "")
	if rig.audited() != "" {
		t.Errorf("something was audited: %q", rig.audited())
	}
}

// Outside the installed service the engine is whatever the developer pointed the
// run at. It is looked at, so the config fits it, and never touched.
func TestConsoleRunNeverReplacesTheEngine(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.k.manage = false
	rig.put(rig.k.staged(), fakePinned)
	rig.put(rig.k.backup(), fakeOld)

	if v := rig.settle(); v != oldEngineVersion {
		t.Errorf("config is to be generated for %q, want %q", v, oldEngineVersion)
	}
	rig.want(fakeOld, fakePinned, fakeOld)
	if rig.k.needsFetch() || rig.k.onTrial() || rig.k.rollback("anything") {
		t.Error("a console run fetched, tried or rolled back an engine")
	}
	rig.want(fakeOld, fakePinned, fakeOld)
}

func TestStatusNamesTheEngineInPlace(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	status := func() map[string]any {
		st, err := rig.r.Status()
		if err != nil {
			t.Fatal(err)
		}
		return st.(map[string]any)
	}

	if _, set := status()["engine_version"]; set {
		t.Error("an engine version is reported before the engine was looked at")
	}
	rig.settle()
	if st := status(); st["engine_version"] != oldEngineVersion || st["engine_wanted"] != enginedl.Version {
		t.Errorf("status on the older engine: version=%v wanted=%v", st["engine_version"], st["engine_wanted"])
	}
	rig.put(rig.k.staged(), fakePinned)
	rig.settle()
	st := status()
	if st["engine_version"] != enginedl.Version {
		t.Errorf("status on the pinned engine: version=%v", st["engine_version"])
	}
	if _, set := st["engine_wanted"]; set {
		t.Error("another engine is reported as wanted while the pinned one is in place")
	}
}

// --- the same, through the service's own loops ---

// keeperLoop runs superviseLoop over a rig. The engine is played by a function
// that looks at which file it was asked to run.
type keeperLoop struct {
	*keeperRig
	started chan string // the content of the engine file, one per start
	crashes atomic.Int32
	online  chan struct{} // closed by goOnline: downloads are attempted from then on
}

// goOnline lets the download attempts through. They are held back until the
// test has seen the first engine start, which is the order things happen in on a
// real machine (the first attempt is 15 seconds in) and the order under test.
func (kl *keeperLoop) goOnline() { close(kl.online) }

func startKeeperLoop(t *testing.T, rig *keeperRig) *keeperLoop {
	t.Helper()
	kl := &keeperLoop{keeperRig: rig, started: make(chan string, 16), online: make(chan struct{})}
	rig.r.enabled.Store(true)
	obtain := rig.r.obtainEngine
	rig.r.obtainEngine = func(ctx context.Context, dest string) error {
		select {
		case <-kl.online:
		case <-ctx.Done():
			return ctx.Err()
		}
		return obtain(ctx, dest)
	}
	rig.r.runEngine = func(ctx context.Context, _ *engine.Supervisor) error {
		content := rig.file(rig.k.live)
		if content == fakeCrashes {
			// What the supervisor reports once its crash-loop breaker trips.
			kl.crashes.Add(1)
			return errors.New("engine crash-looped: 6 consecutive fast failures")
		}
		kl.started <- content
		<-ctx.Done()
		return ctx.Err()
	}
	if err := os.WriteFile(rig.r.configPath(), []byte(loopConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _ = rig.r.superviseLoop(ctx) }()
	go func() { defer wg.Done(); rig.r.superviseEngine(ctx) }()
	t.Cleanup(func() {
		cancel()
		done := make(chan struct{})
		go func() { wg.Wait(); close(done) }()
		select {
		case <-done:
		case <-time.After(loopEventTimeout):
			t.Error("the service loops did not return after cancel")
		}
	})
	return kl
}

func (kl *keeperLoop) awaitStart(t *testing.T, want string) {
	t.Helper()
	select {
	case got := <-kl.started:
		if got != want {
			t.Fatalf("the engine started was %q, want %q", strings.TrimSpace(got), strings.TrimSpace(want))
		}
	case <-time.After(loopEventTimeout):
		t.Fatalf("timed out waiting for %q to start; log:\n%s", strings.TrimSpace(want), kl.log.String())
	}
}

// wantFormat asserts which engine the config on disk was generated for, told
// apart by the 1.14-only dns_mode. While the build itself still pins a 1.13
// engine the two formats are one and there is nothing to tell apart.
func (kl *keeperLoop) wantFormat(t *testing.T, pinned bool) {
	t.Helper()
	if strings.HasPrefix(enginedl.Version, "1.13.") {
		return
	}
	b, err := os.ReadFile(kl.r.genPath())
	if err != nil {
		t.Fatal(err)
	}
	switch has := bytes.Contains(b, []byte(`"dns_mode"`)); {
	case pinned && !has:
		t.Error("the pinned engine was started with a config in the older engine's format")
	case !pinned && has:
		t.Error("the older engine was started with a config in the pinned engine's format")
	}
}

// The whole path of an in-place update, including a network that is not there
// yet: the tunnel comes up on the old engine, downloads fail and are retried, and
// once one succeeds the service switches by itself and drops the old engine after
// the trial.
func TestServiceBringsTheEngineToThePinnedVersion(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	var attempts atomic.Int32
	rig.r.obtainEngine = func(_ context.Context, dest string) error {
		if attempts.Add(1) <= 2 {
			return errors.New("dial tcp: no route to host")
		}
		rig.put(dest, fakePinned)
		return nil
	}
	kl := startKeeperLoop(t, rig)

	kl.awaitStart(t, fakeOld)
	kl.wantFormat(t, false)

	kl.goOnline()
	kl.awaitStart(t, fakePinned)
	kl.wantFormat(t, true)
	if n := attempts.Load(); n != 3 {
		t.Errorf("%d download attempts, want 3 (two failures, then the one that worked)", n)
	}
	if n := strings.Count(rig.log.String(), "could not download sing-box"); n != 2 {
		t.Errorf("%d failed downloads in the log, want 2", n)
	}

	rig.log.await(t, "removed the previous engine")
	rig.want(fakePinned, "", "")

	// Nothing left to do: no further downloads, no further restarts.
	time.Sleep(20 * rig.k.recheck)
	if n := attempts.Load(); n != 3 {
		t.Errorf("the engine was downloaded again after it was in place (%d attempts)", n)
	}
	select {
	case got := <-kl.started:
		t.Errorf("an engine was started again for no reason: %q", strings.TrimSpace(got))
	default:
	}
}

// A new engine that keeps exiting costs one failed start: the service goes back
// to the engine that worked, without waiting for anyone to touch the config.
func TestServiceRollsBackAnEngineThatKeepsExiting(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	var attempts atomic.Int32
	rig.r.obtainEngine = func(_ context.Context, dest string) error {
		attempts.Add(1)
		rig.put(dest, fakeCrashes)
		return nil
	}
	kl := startKeeperLoop(t, rig)

	kl.awaitStart(t, fakeOld)
	kl.goOnline()
	kl.awaitStart(t, fakeOld) // again, after the detour through the new engine
	if n := kl.crashes.Load(); n != 1 {
		t.Errorf("the new engine was given %d runs, want 1", n)
	}
	kl.wantFormat(t, false) // after the rollback, the older engine's format again
	rig.want(fakeOld, "", "")
	if got := rig.audited(); !strings.Contains(got, "replaced the engine") || !strings.Contains(got, "rolled back the engine") {
		t.Errorf("audit: %q", got)
	}

	time.Sleep(20 * rig.k.recheck)
	if n := attempts.Load(); n != 1 {
		t.Errorf("the engine that was rolled back was downloaded %d times, want once", n)
	}
}

// With no network at all nothing changes for the user: the tunnel runs on the
// engine it has, for as long as it takes.
func TestServiceStaysOnTheOlderEngineWithoutANetwork(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	var attempts atomic.Int32
	rig.r.obtainEngine = func(context.Context, string) error {
		attempts.Add(1)
		return errors.New("dial tcp: no route to host")
	}
	kl := startKeeperLoop(t, rig)

	kl.awaitStart(t, fakeOld)
	kl.goOnline()
	deadline := time.Now().Add(loopEventTimeout)
	for attempts.Load() < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if attempts.Load() < 5 {
		t.Fatalf("only %d download attempts: the service gave up", attempts.Load())
	}
	select {
	case got := <-kl.started:
		t.Errorf("failed downloads restarted the engine: %q", strings.TrimSpace(got))
	default:
	}
	rig.want(fakeOld, "", "")
	if rig.audited() != "" {
		t.Errorf("something was audited: %q", rig.audited())
	}
}

// A trial does not end while the engine is not up.
func TestTrialWaitsForAHealthyEngine(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	var healthy atomic.Bool
	rig.k.healthy = func(*engine.Supervisor) bool { return healthy.Load() }
	rig.r.obtainEngine = func(_ context.Context, dest string) error {
		rig.put(dest, fakePinned)
		return nil
	}
	kl := startKeeperLoop(t, rig)
	kl.awaitStart(t, fakeOld)
	kl.goOnline()
	kl.awaitStart(t, fakePinned)

	time.Sleep(10 * rig.k.trial)
	rig.want(fakePinned, "", fakeOld)

	healthy.Store(true)
	rig.log.await(t, "removed the previous engine")
	rig.want(fakePinned, "", "")
}
