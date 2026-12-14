//go:build windows

package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"socksit/internal/enginedl"
	"socksit/internal/updates"
)

// These tests cover the one piece the keeper tests replace with a stub: where
// the service really goes for the engine. Everything it asks for is sent, as
// configured, through an HTTP proxy that the test runs; that proxy is the only
// thing that can answer for the release host (a name that does not resolve), and
// it refuses every other destination. So a request that bypassed update.proxy
// would fail to resolve, and nothing here can reach the real upstream.

const releaseHost = "updates.example.test"

type updateProxy struct {
	*httptest.Server
	engineVersion string
	engine        []byte

	mu   sync.Mutex
	seen []string // what was asked of the proxy, in order
}

func newUpdateProxy(t *testing.T, engineVersion string) *updateProxy {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := updates.PublicKeyB64
	updates.PublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { updates.PublicKeyB64 = oldKey })

	up := &updateProxy{engineVersion: engineVersion, engine: []byte("an engine, as the release channel serves it")}
	manifest := func() []byte {
		m := updates.Manifest{Schema: 1, Product: "socksit", Channel: "pilot", Version: "9.9.9"}
		m.Engine.Version = up.engineVersion
		m.Engine.URL = "http://" + releaseHost + "/socksit/sing-box.exe"
		sum := sha256.Sum256(up.engine)
		m.Engine.SHA256 = hex.EncodeToString(sum[:])
		b, _ := json.Marshal(m)
		return b
	}
	up.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			up.note("CONNECT " + r.Host)
			http.Error(w, "this proxy goes nowhere but the release host", http.StatusForbidden)
			return
		}
		up.note(r.Method + " " + r.URL.String())
		if r.URL.Host != releaseHost {
			http.Error(w, "this proxy goes nowhere but the release host", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/socksit/manifest-pilot.json":
			w.Write(manifest())
		case "/socksit/manifest-pilot.json.sig":
			w.Write([]byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest()))))
		case "/socksit/sing-box.exe":
			w.Write(up.engine)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	return up
}

func (up *updateProxy) note(s string) {
	up.mu.Lock()
	defer up.mu.Unlock()
	up.seen = append(up.seen, s)
}

func (up *updateProxy) asked() []string {
	up.mu.Lock()
	defer up.mu.Unlock()
	return append([]string(nil), up.seen...)
}

// runtimeUpdatingVia is a runtime whose config sends update traffic through the
// test proxy to the release host's "pilot" channel.
func runtimeUpdatingVia(t *testing.T, up *updateProxy) *Runtime {
	t.Helper()
	r := &Runtime{DataDir: t.TempDir(), Version: "9.9.8"}
	cfg := `proxy: {address: proxy.example.com, port: 1080}
apps: [a.exe]
update:
  endpoint: "http://` + releaseHost + `/socksit"
  channel: pilot
  proxy: "` + up.URL + `"
`
	if err := os.WriteFile(r.configPath(), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestEngineIsFetchedFromTheConfiguredChannelThroughTheUpdateProxy(t *testing.T) {
	up := newUpdateProxy(t, enginedl.Version)
	r := runtimeUpdatingVia(t, up)
	dest := filepath.Join(t.TempDir(), "sing-box.exe.new")

	ctx, cancel := context.WithTimeout(context.Background(), loopEventTimeout)
	defer cancel()
	if err := r.fetchEngine(ctx, dest); err != nil {
		t.Fatalf("fetchEngine: %v\nasked of the proxy: %q", err, up.asked())
	}
	got, err := os.ReadFile(dest)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(up.engine) {
		t.Errorf("staged %q, want the engine the channel serves", got)
	}
	// The manifest, its signature, the engine it names — and nothing else: with
	// the engine found in the channel, no other source is asked.
	base := "GET http://" + releaseHost + "/socksit/"
	want := []string{base + "manifest-pilot.json", base + "manifest-pilot.json.sig", base + "sing-box.exe"}
	if asked := up.asked(); strings.Join(asked, "\n") != strings.Join(want, "\n") {
		t.Errorf("asked of the proxy:\n  %s\nwant:\n  %s", strings.Join(asked, "\n  "), strings.Join(want, "\n  "))
	}
	// Nothing but the engine is left next to it.
	if entries, _ := os.ReadDir(filepath.Dir(dest)); len(entries) != 1 {
		t.Errorf("%d files in the staging directory, want the engine alone", len(entries))
	}
}

// "latest" may have moved on to a release with another engine. That engine is
// not this build's, however well it is signed; the service goes on to the
// official archive — still through the proxy — and stages nothing if that fails.
func TestEngineOfAnotherVersionInTheChannelIsNotTaken(t *testing.T) {
	up := newUpdateProxy(t, "9.99.0")
	r := runtimeUpdatingVia(t, up)
	dest := filepath.Join(t.TempDir(), "sing-box.exe.new")

	ctx, cancel := context.WithTimeout(context.Background(), loopEventTimeout)
	defer cancel()
	err := r.fetchEngine(ctx, dest)
	if err == nil {
		t.Fatal("an engine of another version was taken from the channel")
	}
	if !strings.Contains(err.Error(), `"9.99.0"`) || !strings.Contains(err.Error(), "official") {
		t.Errorf("the error does not name both sources that failed: %v", err)
	}
	if _, statErr := os.Stat(dest); !os.IsNotExist(statErr) {
		t.Errorf("something was staged: %v", statErr)
	}

	official, perr := url.Parse(enginedl.OfficialZipURL)
	if perr != nil {
		t.Fatal(perr)
	}
	asked := up.asked()
	if len(asked) == 0 || asked[len(asked)-1] != "CONNECT "+official.Host+":443" {
		t.Errorf("after the channel, the official archive was not asked for through the proxy: %q", asked)
	}
	for _, a := range asked {
		if strings.HasSuffix(a, "/sing-box.exe") {
			t.Errorf("the other version's engine was downloaded: %q", asked)
		}
	}
}

// The schedule of retries when the network is not there: one minute, doubling,
// never rarer than every thirty (scaled down by the rig).
func TestEngineDownloadIsRetriedWithACappedBackoff(t *testing.T) {
	rig := newKeeperRig(t, fakeOld)
	rig.r.obtainEngine = func(context.Context, string) error { return context.DeadlineExceeded }
	rig.settle()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { rig.r.superviseEngine(ctx); close(done) }()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(loopEventTimeout):
			t.Error("superviseEngine did not return after cancel")
		}
	}()

	const marker = "next attempt in "
	deadline := time.Now().Add(loopEventTimeout)
	for strings.Count(rig.log.String(), marker) < 5 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	var got []string
	for _, line := range strings.Split(rig.log.String(), "\n") {
		if i := strings.Index(line, marker); i >= 0 {
			rest := line[i+len(marker):]
			got = append(got, rest[:strings.Index(rest, ":")])
		}
	}
	want := []string{"10ms", "20ms", "40ms", "40ms", "40ms"}
	if len(got) < len(want) || strings.Join(got[:len(want)], " ") != strings.Join(want, " ") {
		t.Errorf("retry delays %v, want %v", got, want)
	}
}
