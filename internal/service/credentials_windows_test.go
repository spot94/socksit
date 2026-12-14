//go:build windows

package service

import "testing"

func TestSetCredentialsKeepsUnchangedField(t *testing.T) {
	r := &Runtime{DataDir: t.TempDir(), restartCh: make(chan struct{}, 1)}
	if err := r.SetCredentials("", "first-password"); err == nil {
		t.Fatal("first credentials must include both fields")
	}
	if err := r.SetCredentials("alice", "first-password"); err != nil {
		t.Fatal(err)
	}
	if err := r.SetCredentials("", "second-password"); err != nil {
		t.Fatal(err)
	}
	user, pass, ok := r.loadCreds()
	if !ok || user != "alice" || pass != "second-password" {
		t.Fatalf("password-only edit changed username: user=%q pass=%q ok=%v", user, pass, ok)
	}
	if err := r.SetCredentials("bob", ""); err != nil {
		t.Fatal(err)
	}
	user, pass, ok = r.loadCreds()
	if !ok || user != "bob" || pass != "second-password" {
		t.Fatalf("username-only edit changed password: user=%q pass=%q ok=%v", user, pass, ok)
	}
	if err := r.SetCredentials("", ""); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := r.loadCreds(); ok {
		t.Fatal("cleared credentials are still stored")
	}
}
