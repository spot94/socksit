//go:build windows

package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"testing"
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
