//go:build embed_engine

// Package assets optionally embeds the sing-box engine so a release build is a
// single self-contained binary. Built with -tags embed_engine, the engine is
// compiled in and extracted at runtime; the default build omits it (lean dev
// builds) and uses the staged assets/bin/sing-box.exe or the installer-bundled
// copy. See plan U2/KTD1.
package assets

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"socksit/internal/enginedl"
)

//go:embed bin/sing-box.exe
var singBox []byte

// Embedded reports whether the engine is compiled into this binary.
func Embedded() bool { return true }

// Extract writes the pinned engine into dir. Size alone cannot authenticate an
// existing executable: compare its full hash before deciding to reuse it.
func Extract(dir string) (string, error) {
	if err := verifyHash(singBox, enginedl.SHA256); err != nil {
		return "", fmt.Errorf("embedded sing-box: %w", err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	engine := filepath.Join(dir, "sing-box.exe")
	if err := writeIfChanged(engine, singBox, enginedl.SHA256); err != nil {
		return "", err
	}
	return engine, nil
}

func verifyHash(data []byte, expected string) error {
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != expected {
		return errors.New("SHA-256 mismatch")
	}
	return nil
}

func writeIfChanged(path string, data []byte, expected string) error {
	if existing, err := os.ReadFile(path); err == nil && verifyHash(existing, expected) == nil {
		return nil
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".sing-box-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	return nil
}
