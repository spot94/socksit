package singbox

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"socksit/internal/config"
	"socksit/internal/enginedl"
)

// The schema of the generated config follows the engine it is for. These tests
// name the version, so they hold whatever engine the build pins; that the pinned
// engine accepts what is generated for it is asserted by every other generator
// test, through `sing-box check`.

// tunOf decodes the generated JSON generically, so the assertions see exactly
// the keys the engine will see rather than what the Go struct can hold.
func tunOf(t *testing.T, c *config.Config) (tun, dns map[string]any) {
	t.Helper()
	js, err := GenerateJSON(c)
	if err != nil {
		t.Fatalf("GenerateJSON: %v", err)
	}
	var doc struct {
		DNS      map[string]any   `json:"dns"`
		Inbounds []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(js, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Inbounds) != 1 {
		t.Fatalf("expected one inbound, got %d", len(doc.Inbounds))
	}
	return doc.Inbounds[0], doc.DNS
}

// The engine's default dns_mode under auto_route is "hijack". SocksIt names the
// mode it depends on instead of inheriting a default: the adapter must get the
// engine's resolver as its DNS (fake-ip does not work otherwise), and nothing may
// start blocking DNS on the user's other adapters.
func TestConfigFor114NamesTheTUNDNSMode(t *testing.T) {
	for name, c := range map[string]*config.Config{
		"allowlist": baseCfg(),
		"proxy all": func() *config.Config { c := baseCfg(); on := true; c.ProxyAll = &on; return c }(),
		"split dns": func() *config.Config {
			c := baseCfg()
			c.VPNDNSRoutes = []config.VPNDNSRoute{{DomainSuffix: ".corp.example", Server: "10.20.30.40", Interface: "OpenConnect"}}
			return c
		}(),
	} {
		t.Run(name, func(t *testing.T) {
			c.EngineVersion = "1.14.9"
			tun, dns := tunOf(t, c)
			if got := tun["dns_mode"]; got != "native" {
				t.Errorf("dns_mode = %v, want native", got)
			}
			if _, set := tun["dns_address"]; set {
				t.Error("dns_address must stay unset: the engine then answers on the address after the TUN's own, as before")
			}
			if tun["auto_route"] != true || tun["strict_route"] != false {
				t.Errorf("auto_route/strict_route = %v/%v, want true/false", tun["auto_route"], tun["strict_route"])
			}
			// Deprecated in 1.14, removed in 1.16; the cache is per server regardless.
			if _, set := dns["independent_cache"]; set {
				t.Error("independent_cache must not be emitted for a 1.14 engine")
			}
		})
	}
}

// An install updated by replacing socksit.exe still has the previous release's
// engine until the pinned one is fetched. The config for it must be exactly what
// that release generated: no dns_mode (1.13 rejects unknown fields), and the
// per-server DNS cache switched on by hand.
func TestConfigFor113IsWhatThePreviousReleaseGenerated(t *testing.T) {
	c := baseCfg()
	c.Apps = []string{"chrome.exe"}
	c.EngineVersion = "1.13.14"

	tun, dns := tunOf(t, c)
	if _, set := tun["dns_mode"]; set {
		t.Error("dns_mode must not be emitted for a 1.13 engine")
	}
	if dns["independent_cache"] != true {
		t.Errorf("independent_cache = %v, want true for a 1.13 engine", dns["independent_cache"])
	}

	// Everything else is the same config.
	newer := *c
	newer.EngineVersion = "1.14.9"
	a, _ := GenerateJSON(c)
	b, _ := GenerateJSON(&newer)
	strip := func(js []byte) string {
		var out []string
		for _, line := range strings.Split(string(js), "\n") {
			if strings.Contains(line, `"dns_mode"`) || strings.Contains(line, `"independent_cache"`) {
				continue
			}
			out = append(out, strings.TrimRight(line, ","))
		}
		return strings.Join(out, "\n")
	}
	if strip(a) != strip(b) {
		t.Errorf("the two configs differ in more than dns_mode/independent_cache:\n--- 1.13\n%s\n--- 1.14\n%s", a, b)
	}

	// Validated against a real 1.13 engine where one is at hand. Once the build
	// pins 1.14 the staged engine no longer is one, hence the separate variable.
	legacy := os.Getenv("SOCKSIT_LEGACY_ENGINE")
	if legacy == "" {
		t.Skip("SOCKSIT_LEGACY_ENGINE not set; skipping `sing-box check` on a 1.13 engine")
	}
	if err := CheckBytes(legacy, a); err != nil {
		t.Fatalf("config for the previous engine failed its check: %v\n---\n%s", err, a)
	}
}

// With no version named, the config is for the engine the build pins.
func TestConfigDefaultsToThePinnedEngine(t *testing.T) {
	named := baseCfg()
	named.EngineVersion = enginedl.Version
	a, err := GenerateJSON(baseCfg())
	if err != nil {
		t.Fatal(err)
	}
	b, err := GenerateJSON(named)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Errorf("the default config is not the one for sing-box %s", enginedl.Version)
	}
}

func TestBeforeEngine114(t *testing.T) {
	for version, want := range map[string]bool{
		"1.13.14":  true,
		"v1.13.21": true,
		" 1.13.0 ": true,
		"1.14.0":   false,
		"1.14.9":   false,
		"1.15.0":   false,
		// Anything else is not ours to guess at: it gets the current schema, and
		// `sing-box check` is the judge.
		"1.12.9":  false,
		"1.130.0": false,
		"garbage": false,
	} {
		if got := beforeEngine114(version); got != want {
			t.Errorf("beforeEngine114(%q) = %v, want %v", version, got, want)
		}
	}
}

// The service tells which engine line the previous run was on from the config it
// left on disk — the one thing that outlives both the engine file and the
// service binary.
func TestGeneratedConfigTellsWhichEngineLineItWasWrittenFor(t *testing.T) {
	for version, wantBefore := range map[string]bool{
		"1.13.14": true,
		"1.13.21": true,
		"1.14.9":  false,
		"1.15.0":  false,
	} {
		c := baseCfg()
		c.EngineVersion = version
		if got := ForEngineBefore114(c); got != wantBefore {
			t.Errorf("ForEngineBefore114 for %s = %v, want %v", version, got, wantBefore)
		}
		js, err := GenerateJSON(c)
		if err != nil {
			t.Fatalf("GenerateJSON for %s: %v", version, err)
		}
		before, ok := WrittenForEngineBefore114(js)
		if !ok {
			t.Errorf("a config generated for %s was not recognised as one", version)
		}
		if before != wantBefore {
			t.Errorf("a config generated for %s reads as written for an engine before 1.14 = %v, want %v", version, before, wantBefore)
		}
	}

	pinned := baseCfg()
	if got, want := ForEngineBefore114(pinned), beforeEngine114(enginedl.Version); got != want {
		t.Errorf("with no engine named, ForEngineBefore114 = %v, want %v (the pinned engine)", got, want)
	}
}

func TestWhatIsNotAGeneratedConfigTellsNothing(t *testing.T) {
	for name, js := range map[string]string{
		"empty":      ``,
		"not json":   `proxy: {address: 10.0.0.1}`,
		"no inbound": `{"log":{"level":"info"}}`,
		"no tun":     `{"inbounds":[{"type":"mixed","tag":"in"}]}`,
	} {
		if before, ok := WrittenForEngineBefore114([]byte(js)); ok || before {
			t.Errorf("%s: got before=%v ok=%v, want neither", name, before, ok)
		}
	}
}
