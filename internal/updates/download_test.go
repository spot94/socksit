package updates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// payloadServer serves a body in two halves, with a pause in between, and can
// be told to keep quiet before the headers or after the first half.
type payloadServer struct {
	*httptest.Server
	body        []byte
	pause       time.Duration // between the halves
	silentAfter string        // "", "connect" (no headers) or "half" (no second half)
	trickle     time.Duration // when set, send one byte per interval, forever
}

func newPayloadServer(t *testing.T, body []byte) *payloadServer {
	t.Helper()
	ps := &payloadServer{body: body}
	release := make(chan struct{})
	ps.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quiet := func() {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
		if ps.silentAfter == "connect" {
			quiet()
			return
		}
		if ps.trickle > 0 {
			for {
				if _, err := w.Write([]byte{'.'}); err != nil {
					return
				}
				w.(http.Flusher).Flush()
				select {
				case <-time.After(ps.trickle):
				case <-r.Context().Done():
					return
				case <-release:
					return
				}
			}
		}
		half := len(ps.body) / 2
		w.Write(ps.body[:half])
		w.(http.Flusher).Flush()
		if ps.silentAfter == "half" {
			quiet()
			return
		}
		time.Sleep(ps.pause)
		w.Write(ps.body[half:])
	}))
	t.Cleanup(func() {
		close(release)
		ps.Close()
	})
	return ps
}

func shortStall(t *testing.T, d time.Duration) {
	t.Helper()
	old := stallTimeout
	stallTimeout = d
	t.Cleanup(func() { stallTimeout = old })
}

func sumOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// The client callers pass is the one they use for manifests, with a timeout of
// seconds over the whole request. A payload takes longer than that to read on a
// slow link, and must not be cut off for it.
func TestDownloadIsNotCutOffByTheClientTimeout(t *testing.T) {
	body := bytes.Repeat([]byte("payload "), 512)
	ps := newPayloadServer(t, body)
	ps.pause = 400 * time.Millisecond

	client := ps.Client()
	client.Timeout = 100 * time.Millisecond
	got, err := DownloadVerified(context.Background(), client, ps.URL, sumOf(body))
	if err != nil {
		t.Fatalf("a body slower than the client timeout failed the download: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Errorf("got %d bytes, want the %d served", len(got), len(body))
	}
	if client.Timeout != 100*time.Millisecond {
		t.Error("the caller's client was modified")
	}
	// A client without a timeout, or no client at all, works the same way.
	if _, err := Download(context.Background(), nil, ps.URL, 1<<20); err != nil {
		t.Errorf("Download with no client: %v", err)
	}
}

// What the client timeout used to catch as a side effect — a connection that
// has gone quiet — is caught on purpose, and reported as what it is.
func TestDownloadGivesUpOnAConnectionThatWentQuiet(t *testing.T) {
	for _, where := range []string{"connect", "half"} {
		t.Run(where, func(t *testing.T) {
			shortStall(t, 150*time.Millisecond)
			ps := newPayloadServer(t, bytes.Repeat([]byte("payload "), 512))
			ps.silentAfter = where

			start := time.Now()
			_, err := Download(context.Background(), ps.Client(), ps.URL, 1<<20)
			if err == nil {
				t.Fatal("a download that stopped receiving data succeeded")
			}
			if !strings.Contains(err.Error(), "no data received for 150ms") {
				t.Errorf("the error does not say the connection went quiet: %v", err)
			}
			if took := time.Since(start); took > 5*time.Second {
				t.Errorf("giving up took %s", took)
			}
		})
	}
}

// A slow link is not a quiet one: as long as bytes keep arriving, only the
// caller's deadline ends the download.
func TestDownloadOnASlowLinkIsBoundedByTheContextAlone(t *testing.T) {
	shortStall(t, 200*time.Millisecond)
	ps := newPayloadServer(t, nil)
	ps.trickle = 20 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Download(ctx, ps.Client(), ps.URL, 1<<20)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the context's deadline", err)
	}
	if took := time.Since(start); took < 600*time.Millisecond {
		t.Errorf("the download was given up after %s, before the deadline: the stall guard fired on a live connection", took)
	}
}

func TestDownloadRefusesAFileOverTheLimit(t *testing.T) {
	body := bytes.Repeat([]byte("x"), 3<<20)
	ps := newPayloadServer(t, body)
	if _, err := Download(context.Background(), ps.Client(), ps.URL, 2<<20); err == nil || !strings.Contains(err.Error(), "larger than the 2 MiB allowed") {
		t.Errorf("err = %v, want a refusal that names the limit", err)
	}
	if got, err := Download(context.Background(), ps.Client(), ps.URL, 3<<20); err != nil || len(got) != len(body) {
		t.Errorf("a file of exactly the limit: %d bytes, %v", len(got), err)
	}
}

func TestDownloadVerifiedChecksTheDigest(t *testing.T) {
	body := []byte("the release, as signed")
	ps := newPayloadServer(t, body)
	if _, err := DownloadVerified(context.Background(), ps.Client(), ps.URL, sumOf([]byte("something else"))); err == nil {
		t.Error("a file that does not match the signed checksum was accepted")
	}
	if _, err := DownloadVerified(context.Background(), ps.Client(), ps.URL, " "+strings.ToUpper(sumOf(body))+"\n"); err != nil {
		t.Errorf("the digest in upper case with whitespace around it: %v", err)
	}
	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	if _, err := DownloadVerified(context.Background(), notFound.Client(), notFound.URL, sumOf(body)); err == nil || !strings.Contains(err.Error(), "HTTP 404") {
		t.Errorf("err = %v, want the HTTP status", err)
	}
}
