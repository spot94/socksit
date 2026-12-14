// Package enginedl pins the sing-box engine SocksIt runs and obtains it on demand,
// so a bare socksit.exe is self-sufficient (no need to ship sing-box.exe
// alongside) and an update that only replaces socksit.exe can still bring the
// engine to the version the new build expects.
//
// Nothing downloaded is trusted because of where it came from: upstream bytes are
// checked against a SHA-256 compiled into the binary, and a copy from a SocksIt
// release is checked against the Ed25519-signed release manifest. An untrusted
// server or CDN can therefore refuse to serve the engine, but cannot make us run
// a tampered one.
package enginedl

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"socksit/internal/updates"
)

// Version and SHA256 must match assets/bin/VERSION and the shipped engine. Bump
// both together when updating the pinned sing-box (TestPinMatchesVersionFile and
// TestStagedEngineIsPinned fail when they drift apart).
const (
	Version = "1.13.14"
	SHA256  = "db0d779948214cf761011d154c3a5da36df20394fa01a9fc798f1dc39fe9d183"

	OfficialZipURL = "https://github.com/SagerNet/sing-box/releases/download/v" + Version +
		"/sing-box-" + Version + "-windows-amd64.zip"
	maxRead = 120 << 20 // 120 MiB cap (engine ~45 MiB, zip ~20 MiB)
)

// The pin as the code consults it. Variables only so tests can stand in a local
// server and bytes of their own; nothing else assigns them.
var (
	officialZipURL = OfficialZipURL
	pinnedSHA256   = SHA256
)

// FallbackReleaseURL is set by release builds to the exact tagged release URL.
// Developer builds leave it empty. The signed manifest must name this engine
// version and authenticate the shipped executable's final, possibly signed bytes.
var FallbackReleaseURL string

// Release names a signed SocksIt release channel that may carry the pinned
// engine: the base URL its manifest is served from, and the channel.
type Release struct {
	Endpoint string
	Channel  string
}

// Ensure writes a verified sing-box.exe to dest. If dest already exists and its
// hash matches, it does nothing. Otherwise it downloads (official first, then the
// SocksIt fallback) and verifies before writing.
func Ensure(ctx context.Context, client *http.Client, dest string) error {
	if verifyFile(dest) == nil {
		return nil // already present and correct
	}
	return Obtain(ctx, client, dest)
}

// Obtain downloads the pinned engine and writes it to dest, replacing whatever is
// there only once the new bytes are verified and fully on disk. Sources are tried
// in order: each given release channel, the official sing-box archive, and the
// release this build was published with.
//
// The given channels go first because they are what the operator configured — in
// a closed network a release mirror may be the only reachable host — and because
// they serve the copy signed with our certificate. A channel is skipped unless
// its manifest names exactly the pinned version: "latest" may have moved on.
func Obtain(ctx context.Context, client *http.Client, dest string, releases ...Release) error {
	client = unbounded(client)
	var errs []string

	for _, rel := range releases {
		if strings.TrimSpace(rel.Endpoint) == "" {
			continue
		}
		b, err := fromRelease(ctx, client, rel)
		if err != nil {
			errs = append(errs, "release "+rel.Endpoint+": "+err.Error())
			continue
		}
		return writeAtomic(dest, b)
	}

	if b, err := download(ctx, client, officialZipURL); err != nil {
		errs = append(errs, "official: "+err.Error())
	} else if exe, err := extractExe(b); err != nil {
		errs = append(errs, "official zip: "+err.Error())
	} else if err := verifyBytes(exe); err != nil {
		errs = append(errs, "official: "+err.Error())
	} else {
		return writeAtomic(dest, exe)
	}

	if FallbackReleaseURL != "" {
		if err := fallback(ctx, client, dest); err != nil {
			errs = append(errs, "fallback: "+err.Error())
		} else {
			return nil
		}
	}

	return fmt.Errorf("could not obtain a verified sing-box.exe %s: %s", Version, strings.Join(errs, "; "))
}

func fallback(ctx context.Context, client *http.Client, dest string) error {
	b, err := fromRelease(ctx, client, Release{Endpoint: FallbackReleaseURL, Channel: "stable"})
	if err != nil {
		return err
	}
	return writeAtomic(dest, b)
}

// fromRelease returns the engine a signed release manifest vouches for.
func fromRelease(ctx context.Context, client *http.Client, rel Release) ([]byte, error) {
	m, err := updates.Fetch(ctx, client, rel.Endpoint, rel.Channel)
	if err != nil {
		return nil, fmt.Errorf("signed release manifest: %w", err)
	}
	if m.Engine.Version != Version {
		return nil, fmt.Errorf("release engine version %q does not match required %q", m.Engine.Version, Version)
	}
	if strings.TrimSpace(m.Engine.URL) == "" || strings.TrimSpace(m.Engine.SHA256) == "" {
		return nil, errors.New("signed manifest has no engine URL or checksum")
	}
	return updates.DownloadVerified(ctx, client, m.Engine.URL, m.Engine.SHA256)
}

// unbounded drops the client's whole-request timeout. That timeout also covers
// reading the body, and the callers' clients set it for manifest-sized requests:
// at 20 seconds a ~20 MiB archive only fits through a fast link. The context
// passed to every request bounds the download instead.
func unbounded(client *http.Client) *http.Client {
	if client == nil {
		client = http.DefaultClient
	}
	if client.Timeout == 0 {
		return client
	}
	c := *client
	c.Timeout = 0
	return &c
}

// Kind says how an engine file relates to the pin.
type Kind int

const (
	// Missing: there is no file to run (absent, or empty).
	Missing Kind = iota
	// Pinned: the pinned release — the upstream bytes, or a copy that reports the
	// pinned version (ours is re-signed with our certificate, so its hash differs).
	Pinned
	// Other: a working engine of another version.
	Other
	// Broken: a file that does not report a version (truncated, blocked, not an engine).
	Broken
)

// Info is the result of Inspect.
type Info struct {
	Kind    Kind
	Version string // what the engine reports; empty for Missing and Broken
}

// probeTimeout bounds one `sing-box version` call.
const probeTimeout = 15 * time.Second

// probe is ProbeVersion, replaceable in tests.
var probe = ProbeVersion

// Inspect classifies the engine at path. The hash settles the common case
// without starting anything; only a file that is not the upstream build is asked
// for its version.
//
// The hash alone cannot be the test: releases ship the engine Authenticode-signed
// with our certificate, which changes its bytes. A hash-only check would call
// every installed copy foreign and replace it on every start.
func Inspect(ctx context.Context, path string) Info {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() || fi.Size() == 0 {
		return Info{Kind: Missing}
	}
	if verifyFile(path) == nil {
		return Info{Kind: Pinned, Version: Version}
	}
	v, err := probe(ctx, path)
	if err != nil {
		return Info{Kind: Broken}
	}
	if v == Version {
		return Info{Kind: Pinned, Version: v}
	}
	return Info{Kind: Other, Version: v}
}

var versionLine = regexp.MustCompile(`(?m)^sing-box version (\S+)`)

// ProbeVersion runs `<path> version` and returns the version the engine reports.
func ProbeVersion(ctx context.Context, path string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, path, "version").Output()
	if err != nil {
		return "", fmt.Errorf("run %s version: %w", filepath.Base(path), err)
	}
	return parseVersion(out)
}

func parseVersion(out []byte) (string, error) {
	m := versionLine.FindSubmatch(out)
	if m == nil {
		return "", errors.New("no version line in the engine's output")
	}
	return strings.TrimPrefix(string(m[1]), "v"), nil
}

func verifyFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	if hex.EncodeToString(h.Sum(nil)) != pinnedSHA256 {
		return errors.New("sha256 mismatch")
	}
	return nil
}

func verifyBytes(b []byte) error {
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != pinnedSHA256 {
		return errors.New("sha256 mismatch")
	}
	return nil
}

func download(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxRead))
}

func extractExe(zipBytes []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		return nil, err
	}
	for _, f := range zr.File {
		if strings.EqualFold(filepath.Base(f.Name), "sing-box.exe") {
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			defer rc.Close()
			return io.ReadAll(io.LimitReader(rc, maxRead))
		}
	}
	return nil, errors.New("sing-box.exe not found in archive")
}

// writeAtomic puts b at dest through a temporary file in the same directory, so
// an interrupted write leaves the previous file (or none) rather than a
// truncated executable — which fails at launch with an opaque "not a valid Win32
// application".
func writeAtomic(dest string, b []byte) error {
	dir := filepath.Dir(dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".sing-box-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op once the rename succeeded
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, dest) // replaces dest in one step (MoveFileEx, REPLACE_EXISTING)
}
