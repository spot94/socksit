package enginedl

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"socksit/internal/updates"
)

func TestParseVersion(t *testing.T) {
	// The real output of the 1.13.14 and 1.14.9 builds, trailing lines included.
	for want, out := range map[string]string{
		"1.13.14": "sing-box version 1.13.14\n\nEnvironment: go1.26.4 windows/amd64\nTags: with_gvisor\nRevision: 25a600d\nCGO: disabled\n",
		"1.14.9":  "sing-box version 1.14.9\n\nEnvironment: go1.26.11 windows/amd64\nTags: with_gvisor,with_quic\nRevision: 45705f2\nCGO: disabled\n",
	} {
		if v, err := parseVersion([]byte(out)); err != nil || v != want {
			t.Fatalf("parseVersion = %q, %v; want %q", v, err, want)
		}
	}
	if v, err := parseVersion([]byte("sing-box version v1.14.9-rc.1\r\n")); err != nil || v != "1.14.9-rc.1" {
		t.Fatalf("parseVersion with a v prefix and CRLF = %q, %v", v, err)
	}
	for _, bad := range []string{"", "not an engine", "version 1.14.9"} {
		if v, err := parseVersion([]byte(bad)); err == nil {
			t.Errorf("parseVersion(%q) = %q, want an error", bad, v)
		}
	}
}

// stubProbe replaces the version probe for one test.
func stubProbe(t *testing.T, version string, err error) *atomic.Int32 {
	t.Helper()
	old := probe
	var calls atomic.Int32
	probe = func(context.Context, string) (string, error) {
		calls.Add(1)
		return version, err
	}
	t.Cleanup(func() { probe = old })
	return &calls
}

// pinBytes makes b the pinned upstream build for one test.
func pinBytes(t *testing.T, b []byte) {
	t.Helper()
	old := pinnedSHA256
	sum := sha256.Sum256(b)
	pinnedSHA256 = hex.EncodeToString(sum[:])
	t.Cleanup(func() { pinnedSHA256 = old })
}

func TestInspect(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ctx := context.Background()

	t.Run("absent and empty files are missing", func(t *testing.T) {
		calls := stubProbe(t, Version, nil)
		if got := Inspect(ctx, filepath.Join(dir, "nope.exe")); got.Kind != Missing {
			t.Errorf("absent file: %+v, want Missing", got)
		}
		if got := Inspect(ctx, write("empty.exe", nil)); got.Kind != Missing {
			t.Errorf("empty file: %+v, want Missing", got)
		}
		if got := Inspect(ctx, dir); got.Kind != Missing {
			t.Errorf("directory: %+v, want Missing", got)
		}
		if calls.Load() != 0 {
			t.Error("a missing engine must not be executed")
		}
	})

	t.Run("upstream bytes are pinned without running them", func(t *testing.T) {
		upstream := []byte("upstream build")
		pinBytes(t, upstream)
		calls := stubProbe(t, "", errors.New("must not run"))
		got := Inspect(ctx, write("upstream.exe", upstream))
		if got.Kind != Pinned || got.Version != Version {
			t.Errorf("got %+v, want Pinned %s", got, Version)
		}
		if calls.Load() != 0 {
			t.Error("a hash match must settle it without executing the file")
		}
	})

	// The release ships the engine re-signed with our certificate: different
	// bytes, same engine. Treating it as foreign would replace every installed
	// copy on every start.
	t.Run("a re-signed copy of the pinned version is pinned", func(t *testing.T) {
		stubProbe(t, Version, nil)
		got := Inspect(ctx, write("signed.exe", []byte("signed copy")))
		if got.Kind != Pinned || got.Version != Version {
			t.Errorf("got %+v, want Pinned %s", got, Version)
		}
	})

	t.Run("another version is reported as such", func(t *testing.T) {
		stubProbe(t, "1.2.3", nil)
		got := Inspect(ctx, write("old.exe", []byte("older engine")))
		if got.Kind != Other || got.Version != "1.2.3" {
			t.Errorf("got %+v, want Other 1.2.3", got)
		}
	})

	t.Run("a file that will not report a version is broken", func(t *testing.T) {
		stubProbe(t, "", errors.New("not a valid Win32 application"))
		if got := Inspect(ctx, write("junk.exe", []byte("junk"))); got.Kind != Broken {
			t.Errorf("got %+v, want Broken", got)
		}
	})
}

// The pin lives in a Go constant and in assets/bin/VERSION (read by the build
// scripts and the release workflow). They are bumped by hand, together.
func TestPinMatchesVersionFile(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "assets", "bin", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	var fileVersion string
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "SINGBOX_VERSION="); ok {
			fileVersion = strings.TrimSpace(v)
		}
	}
	if fileVersion != Version {
		t.Fatalf("assets/bin/VERSION pins %q, enginedl.Version pins %q", fileVersion, Version)
	}
	if !strings.Contains(OfficialZipURL, "/v"+Version+"/sing-box-"+Version+"-windows-amd64.zip") {
		t.Fatalf("OfficialZipURL does not name the pinned version: %s", OfficialZipURL)
	}
}

// The engine fetched for the build is the one the pin describes. Skipped where
// no engine is staged; CI always stages one (build/fetch-engine.ps1).
func TestStagedEngineIsPinned(t *testing.T) {
	staged := filepath.Join("..", "..", "assets", "bin", "sing-box.exe")
	if _, err := os.Stat(staged); err != nil {
		t.Skip("sing-box engine not staged")
	}
	if got := Inspect(context.Background(), staged); got.Kind != Pinned || got.Version != Version {
		t.Fatalf("staged engine is %+v, want Pinned %s", got, Version)
	}
	// Also through the real probe, which the hash match above bypasses.
	if v, err := ProbeVersion(context.Background(), staged); err != nil || v != Version {
		t.Fatalf("staged engine reports %q (%v), want %s", v, err, Version)
	}
}

// releaseServer serves a signed manifest and an engine, like a release channel.
type releaseServer struct {
	*httptest.Server
	engine        []byte
	engineVersion string
	engineDelay   time.Duration // pause in the middle of the engine body
	officialDelay time.Duration // pause in the middle of the official archive
	manifestHangs chan struct{} // when set, the manifest is not answered until it is closed
	manifestHits  atomic.Int32
	engineHits    atomic.Int32
	officialZip   []byte // served at /official.zip when set
	officialHits  atomic.Int32
}

func newReleaseServer(t *testing.T, engine []byte, engineVersion string) *releaseServer {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey := updates.PublicKeyB64
	updates.PublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { updates.PublicKeyB64 = oldKey })

	rs := &releaseServer{engine: engine, engineVersion: engineVersion}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		manifest := func() []byte {
			m := updates.Manifest{Schema: 1, Product: "socksit"}
			m.Engine.Version = rs.engineVersion
			m.Engine.URL = rs.URL + "/sing-box.exe"
			sum := sha256.Sum256(rs.engine)
			m.Engine.SHA256 = hex.EncodeToString(sum[:])
			b, _ := json.Marshal(m)
			return b
		}
		switch r.URL.Path {
		case "/channel/manifest.json":
			rs.manifestHits.Add(1)
			if rs.manifestHangs != nil {
				select {
				case <-rs.manifestHangs:
				case <-r.Context().Done():
				}
				return
			}
			w.Write(manifest())
		case "/channel/manifest.json.sig":
			w.Write([]byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifest()))))
		case "/sing-box.exe":
			rs.engineHits.Add(1)
			half := len(rs.engine) / 2
			w.Write(rs.engine[:half])
			if rs.engineDelay > 0 {
				w.(http.Flusher).Flush()
				time.Sleep(rs.engineDelay)
			}
			w.Write(rs.engine[half:])
		case "/official.zip":
			rs.officialHits.Add(1)
			if rs.officialZip == nil {
				http.NotFound(w, r)
				return
			}
			half := len(rs.officialZip) / 2
			w.Write(rs.officialZip[:half])
			if rs.officialDelay > 0 {
				w.(http.Flusher).Flush()
				time.Sleep(rs.officialDelay)
			}
			w.Write(rs.officialZip[half:])
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(rs.Close)

	// Never let a test reach the real upstream or a real release.
	oldOfficial, oldFallback := officialZipURL, FallbackReleaseURL
	officialZipURL, FallbackReleaseURL = rs.URL+"/official.zip", ""
	t.Cleanup(func() { officialZipURL, FallbackReleaseURL = oldOfficial, oldFallback })
	return rs
}

func (rs *releaseServer) release() Release {
	return Release{Endpoint: rs.URL + "/channel", Channel: "stable"}
}

func zipWith(t *testing.T, name string, content []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(content); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestObtainTakesTheConfiguredReleaseFirst(t *testing.T) {
	signed := []byte("engine signed with our certificate")
	rs := newReleaseServer(t, signed, Version)
	rs.officialZip = zipWith(t, "sing-box.exe", []byte("upstream"))

	dest := filepath.Join(t.TempDir(), "sing-box.exe.new")
	if err := Obtain(context.Background(), rs.Client(), dest, rs.release()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, signed) {
		t.Fatalf("dest holds %q, want the release's engine", got)
	}
	if rs.officialHits.Load() != 0 {
		t.Error("upstream was contacted although the configured release had the engine")
	}
}

// "latest" on the channel may already describe a release that pins a different
// engine. That engine is not ours to run: fall through to the next source.
func TestObtainSkipsAReleaseWithAnotherEngine(t *testing.T) {
	upstream := []byte("upstream build of the pinned version")
	pinBytes(t, upstream)
	rs := newReleaseServer(t, []byte("a newer engine"), "99.0.0")
	rs.officialZip = zipWith(t, "sing-box-"+Version+"-windows-amd64/sing-box.exe", upstream)

	dest := filepath.Join(t.TempDir(), "sing-box.exe.new")
	if err := Obtain(context.Background(), rs.Client(), dest, rs.release()); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, upstream) {
		t.Fatalf("dest holds %q, want the upstream build", got)
	}
	if rs.engineHits.Load() != 0 {
		t.Error("the engine of another version was downloaded")
	}
}

func TestObtainRejectsUpstreamBytesThatAreNotThePin(t *testing.T) {
	rs := newReleaseServer(t, nil, "")
	rs.officialZip = zipWith(t, "sing-box.exe", []byte("tampered"))

	dir := t.TempDir()
	dest := filepath.Join(dir, "sing-box.exe")
	previous := []byte("the engine that was there")
	if err := os.WriteFile(dest, previous, 0o755); err != nil {
		t.Fatal(err)
	}
	err := Obtain(context.Background(), rs.Client(), dest)
	if err == nil {
		t.Fatal("Obtain accepted bytes that do not match the pin")
	}
	if !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Errorf("error does not say why: %v", err)
	}
	// A failed attempt must leave what was there, and nothing half-written.
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, previous) {
		t.Fatalf("dest was changed by a failed download: %q", got)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("leftover files after a failed download: %v", entries)
	}
}

func TestObtainReportsEverySourceItTried(t *testing.T) {
	rs := newReleaseServer(t, []byte("x"), "99.0.0") // wrong version, no upstream archive
	err := Obtain(context.Background(), rs.Client(), filepath.Join(t.TempDir(), "e.exe"),
		Release{}, // an unset endpoint is not a source
		rs.release())
	if err == nil {
		t.Fatal("expected an error with no source able to provide the engine")
	}
	for _, want := range []string{"release " + rs.URL + "/channel", `"99.0.0"`, "official: ", "HTTP 404"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
	if rs.manifestHits.Load() != 1 {
		t.Errorf("manifest fetched %d times, want 1 (the empty release must be skipped)", rs.manifestHits.Load())
	}
}

// Callers hand in the client they use for manifest-sized requests, whose
// whole-request timeout would cut a multi-megabyte body off mid-way.
func TestObtainOutlivesTheClientTimeout(t *testing.T) {
	signed := bytes.Repeat([]byte("engine "), 64)
	rs := newReleaseServer(t, signed, Version)
	rs.engineDelay = 400 * time.Millisecond

	client := rs.Client()
	client.Timeout = 100 * time.Millisecond
	dest := filepath.Join(t.TempDir(), "sing-box.exe.new")
	if err := Obtain(context.Background(), client, dest, rs.release()); err != nil {
		t.Fatalf("a body slower than the client timeout failed the download: %v", err)
	}
	if client.Timeout != 100*time.Millisecond {
		t.Error("the caller's client was modified")
	}
	// The context still bounds it.
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if err := Obtain(ctx, client, dest, rs.release()); err == nil {
		t.Error("a cancelled context did not stop the download")
	}

	// The same goes for the official archive.
	upstream := []byte("upstream build, slowly")
	pinBytes(t, upstream)
	rs.officialZip = zipWith(t, "sing-box-x/sing-box.exe", upstream)
	rs.officialDelay = 400 * time.Millisecond
	if err := Obtain(context.Background(), client, dest); err != nil {
		t.Fatalf("an archive slower than the client timeout failed the download: %v", err)
	}
}

// The client's timeout still applies to manifests, and has to: a channel that
// accepts the connection and then says nothing must not hold up the attempt for
// as long as the whole download is allowed to take, with the official source
// never reached.
func TestChannelThatNeverAnswersDoesNotHoldUpTheOfficialSource(t *testing.T) {
	upstream := []byte("upstream build")
	pinBytes(t, upstream)
	rs := newReleaseServer(t, nil, Version)
	rs.officialZip = zipWith(t, "sing-box-x/sing-box.exe", upstream)
	rs.manifestHangs = make(chan struct{})
	defer close(rs.manifestHangs)

	client := rs.Client()
	client.Timeout = 150 * time.Millisecond
	dest := filepath.Join(t.TempDir(), "sing-box.exe.new")
	start := time.Now()
	if err := Obtain(context.Background(), client, dest, rs.release()); err != nil {
		t.Fatalf("Obtain: %v", err)
	}
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("the silent channel held the download up for %s", took)
	}
	if got, _ := os.ReadFile(dest); !bytes.Equal(got, upstream) {
		t.Errorf("dest holds %q, want the upstream build", got)
	}
}

func TestEnsureLeavesACorrectEngineAlone(t *testing.T) {
	upstream := []byte("upstream build")
	pinBytes(t, upstream)
	rs := newReleaseServer(t, nil, "")
	dest := filepath.Join(t.TempDir(), "sing-box.exe")
	if err := os.WriteFile(dest, upstream, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Ensure(context.Background(), rs.Client(), dest); err != nil {
		t.Fatal(err)
	}
	if rs.officialHits.Load() != 0 {
		t.Error("Ensure downloaded although the engine on disk matches the pin")
	}
}
