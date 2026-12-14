package configserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"socksit/internal/updates"
)

func TestPublicFeedCarriesSignatureOfItsBody(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := store.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	profile := sampleProfile("team-a")
	profile.Migrate = &MigrateView{ConfigURL: "https://new.example/config"}
	if err := store.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuth(dir, false, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	ldap, err := NewLDAP(dir)
	if err != nil {
		t.Fatal(err)
	}
	server := New(store, auth, NewAudit(dir), ldap)
	for _, path := range []string{"/configs/team-a/socksit.yaml", "/configs/team-a/migrate.yaml"} {
		rec := httptest.NewRecorder()
		server.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, path, nil))
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: HTTP %d", path, rec.Code)
		}
		if err := updates.VerifyWithKeyB64(rec.Body.Bytes(), rec.Header().Get("X-SocksIt-Signature"), pub); err != nil {
			t.Fatalf("GET %s: body and signature header disagree: %v", path, err)
		}
	}
}

func TestHTTPProfileSaveReportsRevisionConflict(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveProfile(sampleProfile("team-a")); err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuth(dir, false, time.Minute, "")
	if err != nil {
		t.Fatal(err)
	}
	ldap, err := NewLDAP(dir)
	if err != nil {
		t.Fatal(err)
	}
	token, csrf := auth.StartSession("192.0.2.1", RoleAdmin, "Admin", "local")
	req := httptest.NewRequest(http.MethodPost, "/api/profiles/team-a", strings.NewReader(`{"address":"10.0.0.2","port":1080,"mode":"allowlist"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	New(store, auth, NewAudit(dir), ldap).Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("stale browser edit returned HTTP %d: %s", rec.Code, rec.Body.String())
	}
}
