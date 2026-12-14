//go:build windows

package service

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"socksit/internal/engine"
)

// These tests drive superviseLoop itself. The engine is played by fakeEngines,
// so no sing-box is ever started and no TUN is created; the real binary is used
// only for `sing-box check`, which the loop runs on every generated config.

// loopConfig is a config the loop accepts. The proxy is a name, so the loop does
// not go looking for an adapter that routes to it, and the Clash API sits on a
// port of its own, away from an engine that may be running on the same machine.
const loopConfig = `proxy: {address: proxy.example.com, port: 1080}
apps: [a.exe]
mode: allowlist
control: {clash_api: "127.0.0.1:19797"}
`

// loopEventTimeout is how long a test waits for the loop to reach a step. It is
// generous because a step can include a `sing-box check`.
const loopEventTimeout = 30 * time.Second

func loopEngine(t *testing.T) string {
	t.Helper()
	if p := os.Getenv("SOCKSIT_ENGINE"); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	cand := filepath.Join("..", "..", "assets", "bin", "sing-box.exe")
	if _, err := os.Stat(cand); err == nil {
		abs, _ := filepath.Abs(cand)
		return abs
	}
	t.Skip("sing-box engine not staged; superviseLoop cannot validate a config without it")
	return ""
}

// fakeEngines plays the engine. One "runs" until its context is cancelled; with
// hold set it then stays up — like a sing-box that ignores being terminated —
// until the test calls release.
type fakeEngines struct {
	hold      bool
	started   chan struct{} // one tick per engine start
	cancelled chan struct{} // one tick per engine that saw its cancel
	released  chan struct{}
	once      sync.Once
	starts    atomic.Int32
	live      atomic.Int32
	overlap   atomic.Bool // two engines were up at the same time
}

func newFakeEngines(hold bool) *fakeEngines {
	return &fakeEngines{
		hold:      hold,
		started:   make(chan struct{}, 8),
		cancelled: make(chan struct{}, 8),
		released:  make(chan struct{}),
	}
}

func (f *fakeEngines) release() { f.once.Do(func() { close(f.released) }) }

func (f *fakeEngines) run(ctx context.Context, _ *engine.Supervisor) error {
	if f.live.Add(1) > 1 {
		f.overlap.Store(true)
	}
	defer f.live.Add(-1)
	f.starts.Add(1)
	f.started <- struct{}{}
	<-ctx.Done()
	f.cancelled <- struct{}{}
	if f.hold {
		<-f.released
	}
	return ctx.Err()
}

// logTap turns two runtime log lines into events, so a test waits for the loop
// to reach a point instead of sleeping and hoping it has.
type logTap struct {
	stopTimedOut chan struct{} // a wait for the engine to stop ran out
	rejected     chan struct{} // a reload was refused
}

func (l *logTap) Write(p []byte) (int, error) {
	switch {
	case bytes.Contains(p, []byte("engine did not stop within")):
		l.stopTimedOut <- struct{}{}
	case bytes.Contains(p, []byte("reload rejected")):
		l.rejected <- struct{}{}
	}
	return len(p), nil
}

type loopRun struct {
	r      *Runtime
	eng    *fakeEngines
	log    *logTap
	result chan error // what superviseLoop returned
}

// startLoop runs superviseLoop over a temp data dir with a valid config.
// stopTimeout of zero keeps the production bound.
func startLoop(t *testing.T, hold bool, stopTimeout time.Duration) *loopRun {
	t.Helper()
	enginePath := loopEngine(t)
	lr := &loopRun{
		eng:    newFakeEngines(hold),
		log:    &logTap{stopTimedOut: make(chan struct{}, 8), rejected: make(chan struct{}, 8)},
		result: make(chan error, 1),
	}
	lr.r = &Runtime{
		DataDir:     t.TempDir(),
		EnginePath:  enginePath,
		restartCh:   make(chan struct{}, 1),
		log:         lr.log,
		runEngine:   lr.eng.run,
		stopTimeout: stopTimeout,
	}
	lr.r.enabled.Store(true)
	if err := os.WriteFile(lr.r.configPath(), []byte(loopConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	exited := make(chan struct{})
	go func() {
		lr.result <- lr.r.superviseLoop(ctx)
		close(exited)
	}()
	// Registered after t.TempDir, so it runs first: the loop must be gone before
	// its data dir is removed.
	t.Cleanup(func() {
		cancel()
		lr.eng.release()
		select {
		case <-exited:
		case <-time.After(loopEventTimeout):
			t.Error("superviseLoop did not return after cancel")
		}
	})
	return lr
}

func awaitTick(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(loopEventTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

// awaitGiveUp waits for the loop to end with its "engine did not stop" error.
// The caller has already consumed the tick of every engine it expected, so one
// more start here is the very thing these tests exist to catch.
func awaitGiveUp(t *testing.T, lr *loopRun) {
	t.Helper()
	select {
	case err := <-lr.result:
		if err == nil || !strings.Contains(err.Error(), "did not stop") {
			t.Fatalf("the loop ended with %v, want the engine-did-not-stop error", err)
		}
	case <-lr.eng.started:
		t.Fatal("an engine was started while the previous one had not stopped")
	case <-time.After(loopEventTimeout):
		t.Fatal("the loop neither started an engine nor gave up")
	}
}

func (lr *loopRun) mustStillRun(t *testing.T) {
	t.Helper()
	select {
	case err := <-lr.result:
		t.Fatalf("the loop ended: %v", err)
	default:
	}
}

func (lr *loopRun) mustHaveStarted(t *testing.T, want int32) {
	t.Helper()
	if n := lr.eng.starts.Load(); n != want {
		t.Errorf("%d engine(s) started, want %d", n, want)
	}
	if lr.eng.overlap.Load() {
		t.Error("two engines were up at the same time")
	}
}

// A reload must never put a second engine on the TUN of one that has not gone.
// When the old engine outlasts both waits the loop gives up: the service then
// exits, its job object kills the engine, and the SCM starts a clean service.
func TestReloadGivesUpRatherThanStartASecondEngine(t *testing.T) {
	lr := startLoop(t, true, 150*time.Millisecond)
	awaitTick(t, lr.eng.started, "the first engine to start")

	if err := lr.r.Reload(); err != nil {
		t.Fatal(err)
	}
	awaitGiveUp(t, lr)
	if waits := len(lr.log.stopTimedOut); waits != 2 {
		t.Errorf("gave up after %d wait(s) for the engine, want 2", waits)
	}
	lr.mustHaveStarted(t, 1)
}

// An engine that is merely slow gets a second wait, and the reload goes through
// once it has gone — the service does not have to die for it.
func TestReloadWaitsOutASlowEngine(t *testing.T) {
	lr := startLoop(t, true, 2*time.Second)
	awaitTick(t, lr.eng.started, "the first engine to start")

	if err := lr.r.Reload(); err != nil {
		t.Fatal(err)
	}
	awaitTick(t, lr.log.stopTimedOut, "the first wait to run out")
	lr.eng.release() // the old engine goes during the second wait
	awaitTick(t, lr.eng.started, "the second engine to start")
	lr.mustStillRun(t)
	lr.mustHaveStarted(t, 2)
}

// A pause starts nothing, so a stuck engine is no reason to end the service: the
// SCM would restart it and proxying would be back on behind the user's back. The
// loop idles and settles the engine when proxying is switched on again.
func TestPauseWithAStuckEngineKeepsTheRuntimeUp(t *testing.T) {
	const stopTimeout = 300 * time.Millisecond

	pauseOnStuckEngine := func(t *testing.T) *loopRun {
		lr := startLoop(t, true, stopTimeout)
		awaitTick(t, lr.eng.started, "the first engine to start")
		if err := lr.r.Toggle(false); err != nil {
			t.Fatal(err)
		}
		awaitTick(t, lr.log.stopTimedOut, "the wait for the engine to run out")
		select {
		case err := <-lr.result:
			t.Fatalf("pausing ended the runtime: %v", err)
		case <-time.After(4 * stopTimeout):
		}
		lr.mustHaveStarted(t, 1)
		return lr
	}

	t.Run("resumes once the engine has gone", func(t *testing.T) {
		lr := pauseOnStuckEngine(t)
		lr.eng.release()
		if err := lr.r.Toggle(true); err != nil {
			t.Fatal(err)
		}
		awaitTick(t, lr.eng.started, "an engine to start after resuming")
		lr.mustStillRun(t)
		lr.mustHaveStarted(t, 2)
	})

	t.Run("gives up if the engine is still there on resume", func(t *testing.T) {
		lr := pauseOnStuckEngine(t)
		if err := lr.r.Toggle(true); err != nil {
			t.Fatal(err)
		}
		awaitGiveUp(t, lr)
		lr.mustHaveStarted(t, 1)
	})
}

// The gate in front of a reload must not hold back a pause. With a config on
// disk that cannot be loaded, a reload is refused and the engine keeps running,
// while switching proxying off still stops it.
func TestBrokenConfigBlocksAReloadButNotAPause(t *testing.T) {
	lr := startLoop(t, false, 0)
	awaitTick(t, lr.eng.started, "the first engine to start")

	if err := os.WriteFile(lr.r.configPath(), []byte("proxy: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := lr.r.Reload(); err != nil {
		t.Fatal(err)
	}
	awaitTick(t, lr.log.rejected, "the reload to be refused")
	if len(lr.eng.cancelled) != 0 {
		t.Fatal("a refused reload stopped the running engine")
	}

	if err := lr.r.Toggle(false); err != nil {
		t.Fatal(err)
	}
	awaitTick(t, lr.eng.cancelled, "the pause to stop the engine")
	lr.mustStillRun(t)
	lr.mustHaveStarted(t, 1)
	if st, _ := lr.r.Status(); st.(map[string]any)["state"] != "disabled" {
		t.Errorf("status after the pause: %v, want disabled", st)
	}
}
