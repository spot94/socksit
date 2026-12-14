//go:build embed_engine

package assets

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestWriteIfChangedReplacesSameSizeTampering(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sing-box.exe")
	good := []byte("trusted engine")
	bad := []byte("altered engine")
	if len(good) != len(bad) {
		t.Fatal("test needs equal-size payloads")
	}
	if err := os.WriteFile(path, bad, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(good)
	if err := writeIfChanged(path, good, hex.EncodeToString(sum[:])); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(good) {
		t.Fatalf("stored %q instead of verified payload", got)
	}
}
