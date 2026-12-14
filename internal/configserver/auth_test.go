package configserver

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestAuthPasswordPolicyAndLockout(t *testing.T) {
	a, err := NewAuth(t.TempDir(), false, 30*time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if a.HasAdmin() {
		t.Fatal("no admin should exist yet")
	}
	if err := a.SetPassword("short"); err == nil {
		t.Fatal("short password should be rejected")
	}
	if err := a.SetPassword("a-good-password"); err != nil {
		t.Fatalf("valid password: %v", err)
	}
	if !a.HasAdmin() {
		t.Fatal("admin should exist after SetPassword")
	}

	// Correct password logs in and issues distinct session + csrf tokens.
	tok, csrf, err := a.Login("1.2.3.4", "a-good-password")
	if err != nil || tok == "" || csrf == "" || tok == csrf {
		t.Fatalf("login: tok=%q csrf=%q err=%v", tok, csrf, err)
	}

	// Brute-force: repeated wrong passwords eventually lock the IP out.
	locked := false
	for i := 0; i < maxLoginFails+1; i++ {
		if _, _, err := a.Login("9.9.9.9", "wrong"); err != nil && err.Error() == "too many attempts — try again later" {
			locked = true
			break
		}
	}
	if !locked {
		t.Fatal("expected a lockout after repeated failures")
	}
}

func TestFailedLoginTrackingIsBounded(t *testing.T) {
	a, err := NewAuth(t.TempDir(), false, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxTrackedIPs+20; i++ {
		a.Fail(fmt.Sprintf("198.51.%d.%d", i/256, i%256))
	}
	if len(a.fails) > maxTrackedIPs {
		t.Fatalf("failed-login table grew to %d entries", len(a.fails))
	}
	for i := 0; i < maxLoginFails; i++ {
		a.Fail("198.51.100.100")
	}
	if !a.LockedOut("198.51.100.101") {
		t.Fatal("new addresses at capacity should share the overflow lockout")
	}
}

func TestBootstrapFromEnv(t *testing.T) {
	a, err := NewAuth(t.TempDir(), false, time.Minute, "env-provided-pass")
	if err != nil {
		t.Fatal(err)
	}
	if !a.HasAdmin() {
		t.Fatal("ADMIN_PASSWORD should bootstrap the admin")
	}
	if _, _, err := a.Login("1.1.1.1", "env-provided-pass"); err != nil {
		t.Fatalf("login with env password: %v", err)
	}
}

func TestOnlyOneConcurrentBootstrapWins(t *testing.T) {
	a, err := NewAuth(t.TempDir(), false, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	passwords := []string{"first-password", "second-password"}
	results := make([]error, len(passwords))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, password := range passwords {
		wg.Add(1)
		go func(i int, password string) {
			defer wg.Done()
			<-start
			results[i] = a.SetPassword(password)
		}(i, password)
	}
	close(start)
	wg.Wait()
	winner := -1
	for i, err := range results {
		if err == nil {
			if winner != -1 {
				t.Fatal("both setup attempts succeeded")
			}
			winner = i
		} else if !errors.Is(err, ErrAdminAlreadyConfigured) {
			t.Fatalf("setup %d: %v", i, err)
		}
	}
	if winner == -1 {
		t.Fatalf("neither setup attempt succeeded: %v", results)
	}
	if _, _, err := a.Login("192.0.2.1", passwords[winner]); err != nil {
		t.Fatalf("winning password rejected: %v", err)
	}
	if _, _, err := a.Login("192.0.2.2", passwords[1-winner]); err == nil {
		t.Fatal("losing password replaced the first administrator")
	}
}

func TestClientIPTrustBoundary(t *testing.T) {
	a, err := NewAuth(t.TempDir(), false, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.SetTrustedProxies("127.0.0.1/32,10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("POST", "/api/login", nil)
	req.RemoteAddr = "198.51.100.2:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.20")
	if got := a.clientIP(req); got != "198.51.100.2" {
		t.Fatalf("untrusted peer spoofed IP: %q", got)
	}
	req.RemoteAddr = "127.0.0.1:1234"
	req.Header.Set("X-Forwarded-For", "203.0.113.20, 10.2.2.2")
	if got := a.clientIP(req); got != "203.0.113.20" {
		t.Fatalf("trusted proxy chain: %q", got)
	}
	req.Header.Set("X-Forwarded-For", "203.0.113.20, garbage")
	if got := a.clientIP(req); got != "127.0.0.1" {
		t.Fatalf("malformed chain should use TCP peer, got %q", got)
	}
}
