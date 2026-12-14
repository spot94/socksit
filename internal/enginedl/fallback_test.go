package enginedl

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
	"os"
	"path/filepath"
	"testing"

	"socksit/internal/updates"
)

func TestFallbackUsesTaggedSignedManifestForFinalEngineBytes(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oldKey, oldURL := updates.PublicKeyB64, FallbackReleaseURL
	updates.PublicKeyB64 = base64.StdEncoding.EncodeToString(pub)
	t.Cleanup(func() { updates.PublicKeyB64, FallbackReleaseURL = oldKey, oldURL })
	// Simulates an Authenticode-signed release EXE whose hash differs from the
	// original upstream pin but is authenticated by the signed release manifest.
	shipped := []byte("signed release engine bytes")
	sum := sha256.Sum256(shipped)
	var manifestBody, manifestSig []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/tagged/manifest.json":
			w.Write(manifestBody)
		case "/tagged/manifest.json.sig":
			w.Write(manifestSig)
		case "/sing-box.exe":
			w.Write(shipped)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	FallbackReleaseURL = srv.URL + "/tagged"
	m := updates.Manifest{Schema: 1, Product: "socksit"}
	m.Engine.Version = Version
	m.Engine.URL = srv.URL + "/sing-box.exe"
	m.Engine.SHA256 = hex.EncodeToString(sum[:])
	manifestBody, err = json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	manifestSig = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBody)))
	dest := filepath.Join(t.TempDir(), "sing-box.exe")
	if err := fallback(context.Background(), srv.Client(), dest); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dest)
	if err != nil || string(got) != string(shipped) {
		t.Fatalf("fallback wrote %q: %v", got, err)
	}
	m.Engine.Version = "wrong-version"
	manifestBody, _ = json.Marshal(m)
	manifestSig = []byte(base64.StdEncoding.EncodeToString(ed25519.Sign(priv, manifestBody)))
	if err := fallback(context.Background(), srv.Client(), filepath.Join(t.TempDir(), "wrong.exe")); err == nil {
		t.Fatal("fallback accepted a signed manifest for a different engine version")
	}
}
