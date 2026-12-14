//go:build windows

package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"socksit/internal/config"
)

func TestSignedFeedUsesSignatureOnSameResponse(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("proxy: trusted\n")
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	sigGets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feed.sig" {
			sigGets++
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-SocksIt-Signature", sig)
		w.Write(body)
	}))
	defer srv.Close()
	got, err := fetchSignedBytes(context.Background(), srv.Client(), srv.URL+"/feed", base64.StdEncoding.EncodeToString(pub), 1024, 1024)
	if err != nil || string(got) != string(body) || sigGets != 0 {
		t.Fatalf("in-response signature: body=%q sig GETs=%d err=%v", got, sigGets, err)
	}
}

func TestInvalidResponseSignatureNeverFallsBack(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("proxy: trusted\n")
	validSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	sigGets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feed.sig" {
			sigGets++
			w.Write([]byte(validSig))
			return
		}
		w.Header().Set("X-SocksIt-Signature", "invalid")
		w.Write(body)
	}))
	defer srv.Close()
	if _, err := fetchSignedBytes(context.Background(), srv.Client(), srv.URL+"/feed", base64.StdEncoding.EncodeToString(pub), 1024, 1024); err == nil {
		t.Fatal("invalid in-response signature was accepted")
	}
	if sigGets != 0 {
		t.Fatalf("invalid signed response fell back to %d sidecar GETs", sigGets)
	}
}

func TestLegacySignedFeedRetriesMixedPair(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldBody := []byte("proxy: old\n")
	newBody := []byte("proxy: new\n")
	newSig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, newBody))
	bodyGets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/feed.sig" {
			w.Write([]byte(newSig))
			return
		}
		bodyGets++
		if bodyGets == 1 {
			w.Write(oldBody)
		} else {
			w.Write(newBody)
		}
	}))
	defer srv.Close()
	got, err := fetchSignedBytes(context.Background(), srv.Client(), srv.URL+"/feed", base64.StdEncoding.EncodeToString(pub), 1024, 1024)
	if err != nil || string(got) != string(newBody) || bodyGets != 2 {
		t.Fatalf("legacy retry: body=%q GETs=%d err=%v", got, bodyGets, err)
	}
}

// A profile nobody is migrating has no migrate.yaml, and that is how nearly every
// refresh goes — so it must not put a warning in the log each time. Everything
// that says the sidecar is there but cannot be trusted, or that the server could
// not answer, still has to be visible.
func TestMigrateSidecarWarnsOnlyWhenSomethingIsWrong(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte("update_channel: beta\n")
	good := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	bad := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, []byte("something else")))

	cases := []struct {
		name     string
		sidecar  func(w http.ResponseWriter, r *http.Request)
		sig      func(w http.ResponseWriter, r *http.Request)
		wantOK   bool
		wantWarn bool
	}{
		{
			name:    "no sidecar",
			sidecar: http.NotFound,
			sig:     http.NotFound,
		},
		{
			name: "signed sidecar",
			sidecar: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-SocksIt-Signature", good)
				w.Write(body)
			},
			sig:    http.NotFound,
			wantOK: true,
		},
		{
			name:     "sidecar without any signature",
			sidecar:  func(w http.ResponseWriter, r *http.Request) { w.Write(body) },
			sig:      http.NotFound,
			wantWarn: true,
		},
		{
			name: "sidecar with a signature of something else",
			sidecar: func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-SocksIt-Signature", bad)
				w.Write(body)
			},
			sig:      http.NotFound,
			wantWarn: true,
		},
		{
			name: "server error",
			sidecar: func(w http.ResponseWriter, r *http.Request) {
				http.Error(w, "boom", http.StatusInternalServerError)
			},
			sig:      http.NotFound,
			wantWarn: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/configs/office/migrate.yaml":
					tc.sidecar(w, r)
				case "/configs/office/migrate.yaml.sig":
					tc.sig(w, r)
				default:
					t.Errorf("unexpected request for %s", r.URL.Path)
					http.NotFound(w, r)
				}
			}))
			defer srv.Close()

			var log bytes.Buffer
			r := &Runtime{log: &log}
			cfg := &config.Config{}
			cfg.ConfigSource.URL = srv.URL + "/configs/office/socksit.yaml"
			cfg.ConfigSource.PubKey = base64.StdEncoding.EncodeToString(pub)

			m, ok := r.fetchMigrate(context.Background(), srv.Client(), cfg)
			if ok != tc.wantOK {
				t.Fatalf("ok = %v, want %v (log: %q)", ok, tc.wantOK, log.String())
			}
			if tc.wantOK && m.UpdateChannel != "beta" {
				t.Fatalf("sidecar was accepted but not read: %+v", m)
			}
			if warned := strings.Contains(log.String(), "WARN"); warned != tc.wantWarn {
				t.Fatalf("warned = %v, want %v (log: %q)", warned, tc.wantWarn, log.String())
			}
		})
	}
}
