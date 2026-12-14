//go:build windows

package service

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRejectedPreflightLeavesRunningConfigFileUntouched(t *testing.T) {
	dir := t.TempDir()
	r := &Runtime{DataDir: dir, EnginePath: filepath.Join(dir, "missing-engine.exe")}
	old := []byte(`{"previous":"working"}`)
	if err := os.WriteFile(r.genPath(), old, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.configPath(), []byte("proxy: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.preflightConfig(); err == nil {
		t.Fatal("invalid YAML passed preflight")
	}
	got, err := os.ReadFile(r.genPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(old) {
		t.Fatalf("preflight changed the running config: %q", got)
	}
}

// Pausing is a request to drop the tunnel. It went through the same gate as a
// reload, so with a broken file on disk the engine kept running while Status
// reported "disabled".
func TestPauseIsNotGatedOnTheCandidateConfig(t *testing.T) {
	dir := t.TempDir()
	r := &Runtime{DataDir: dir, EnginePath: filepath.Join(dir, "missing-engine.exe")}
	if err := os.WriteFile(r.configPath(), []byte("proxy: [invalid"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.enabled.Store(true)
	if err := r.reloadGate(); err == nil {
		t.Fatal("a reload onto invalid YAML passed the gate")
	}
	r.enabled.Store(false)
	if err := r.reloadGate(); err != nil {
		t.Fatalf("pause was held back by the config on disk: %v", err)
	}
}
