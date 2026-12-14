package configserver

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type gatedBody struct {
	reader  io.Reader
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *gatedBody) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.entered)
		<-b.release
	})
	return b.reader.Read(p)
}

func TestRequireAdminBlocksOperator(t *testing.T) {
	a, err := NewAuth(t.TempDir(), false, time.Minute, "a-good-password")
	if err != nil {
		t.Fatal(err)
	}
	admTok, _ := a.StartSession("1.1.1.1", RoleAdmin, "Admin", "local")
	opTok, _ := a.StartSession("1.1.1.1", RoleOperator, "Op", "ldap")
	h := a.requireAdmin(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	for _, c := range []struct {
		tok  string
		want int
	}{{admTok, 200}, {opTok, 403}} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest("GET", "/", nil)
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: c.tok})
		h(rec, req)
		if rec.Code != c.want {
			t.Errorf("token role gate: got %d, want %d", rec.Code, c.want)
		}
	}
}

func TestOperatorCannotGainMigrationRightsAfterLogout(t *testing.T) {
	dir := t.TempDir()
	store, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.GenerateKey(); err != nil {
		t.Fatal(err)
	}
	profile := sampleProfile("team-a")
	profile.Migrate = &MigrateView{ConfigURL: "https://old.example/config"}
	if err := store.SaveProfile(profile); err != nil {
		t.Fatal(err)
	}
	auth, err := NewAuth(dir, false, time.Minute, "a-good-password")
	if err != nil {
		t.Fatal(err)
	}
	ldap, err := NewLDAP(dir)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(store, auth, NewAudit(dir), ldap)
	token, csrf := auth.StartSession("192.0.2.1", RoleOperator, "Operator", "ldap")
	input := `{"revision":"` + profile.Revision + `","address":"10.0.0.2","port":1080,"mode":"allowlist","apps":["chrome.exe"],"migrate":{"configUrl":"https://attacker.example/config"}}`
	gate := &gatedBody{reader: strings.NewReader(input), entered: make(chan struct{}), release: make(chan struct{})}
	req := httptest.NewRequest(http.MethodPost, "/api/profiles/team-a", gate)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", csrf)
	req.AddCookie(&http.Cookie{Name: sessionCookie, Value: token})
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		srv.Handler().ServeHTTP(rec, req)
		close(done)
	}()
	select {
	case <-gate.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("save never reached the request body")
	}
	auth.Logout(req)
	close(gate.release)
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("save did not finish after logout")
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("already-authorized operator request should retain its role, got %d: %s", rec.Code, rec.Body.String())
	}
	got, err := store.GetProfile("team-a")
	if err != nil {
		t.Fatal(err)
	}
	if got.Migrate == nil || got.Migrate.ConfigURL != "https://old.example/config" {
		t.Fatalf("operator changed migration after logout: %+v", got.Migrate)
	}
}

func TestLDAPStoreRoundtrip(t *testing.T) {
	dir := t.TempDir()
	l, _ := NewLDAP(dir)
	if l.Enabled() {
		t.Fatal("should start disabled")
	}
	cfg := LDAPConfig{Enabled: true, URL: "ldaps://dc:636", BaseDN: "DC=x", UserFilter: "(sAMAccountName={user})",
		AdminFilter: "(memberOf=CN=A)", BindDN: "CN=svc", BindPassword: "secret"}
	if err := l.Save(cfg); err != nil {
		t.Fatalf("save: %v", err)
	}
	if !l.Enabled() {
		t.Fatal("should be enabled")
	}
	if l.Config().BindPassword != "" {
		t.Fatal("Config() must blank the bind password")
	}
	if l.raw().BindPassword != "secret" {
		t.Fatal("raw() should keep the password")
	}
	// Blank password on save keeps the stored one; other fields update.
	c2 := cfg
	c2.BindPassword = ""
	c2.URL = "ldaps://dc2:636"
	if err := l.Save(c2); err != nil {
		t.Fatal(err)
	}
	if l.raw().BindPassword != "secret" || l.raw().URL != "ldaps://dc2:636" {
		t.Fatalf("blank pw should keep secret + update url, got %q %q", l.raw().BindPassword, l.raw().URL)
	}
	// Validation.
	if err := l.Save(LDAPConfig{Enabled: true, URL: "ldaps://x"}); err == nil {
		t.Fatal("enabled without base DN should be rejected")
	}
	if err := l.Save(LDAPConfig{Enabled: true, URL: "ldaps://x", BaseDN: "DC=x", UserFilter: "no-placeholder", AdminFilter: "(x)"}); err == nil {
		t.Fatal("user filter without {user} should be rejected")
	}
	// Persist across reload.
	l2, _ := NewLDAP(dir)
	if !l2.Enabled() || l2.raw().BindPassword != "secret" {
		t.Fatal("config should persist on disk")
	}
}
