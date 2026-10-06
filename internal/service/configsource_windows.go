//go:build windows

package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"socksit/internal/config"
	"socksit/internal/updates"
)

// configFetchResult is the JSON-friendly status of the managed-config feed.
type configFetchResult struct {
	Managed  bool   `json:"managed"`
	URL      string `json:"url"`
	Signed   bool   `json:"signed"`
	Interval string `json:"interval"`
	Fetched  string `json:"fetched"` // RFC3339 of the last successful fetch, or ""
	Changed  bool   `json:"changed"` // the last fetch changed the local config
	Error    string `json:"error"`
}

// ConfigStatus returns the last cached managed-config status.
func (r *Runtime) ConfigStatus() (any, error) {
	if p := r.lastConfig.Load(); p != nil {
		return *p, nil
	}
	cfg := r.lenientConfig()
	return configFetchResult{Managed: cfg.ConfigManaged(), URL: cfg.ConfigSource.URL, Signed: cfg.ConfigSigned(), Interval: cfg.ConfigSource.Interval}, nil
}

// ConfigFetch fetches the managed config now and returns the result (errors are
// folded into Result.Error so the UI always gets a payload).
func (r *Runtime) ConfigFetch() (any, error) {
	res, _ := r.fetchConfig(context.Background())
	return res, nil
}

// superviseConfigSource fetches the managed config shortly after start and then
// on the configured interval, applying it (via the hot-reload watcher) when it
// changes. Runs until ctx is cancelled.
func (r *Runtime) superviseConfigSource(ctx context.Context) {
	timer := time.NewTimer(10 * time.Second) // fetch soon after start
	defer timer.Stop()
	fails := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		next := 5 * time.Minute // re-check whether managed mode was enabled
		cfg := r.lenientConfig()
		if cfg.ConfigManaged() {
			if _, err := r.fetchConfig(ctx); err != nil {
				fails++
				next = nextFetchDelay(cfg.ConfigEvery(), fails)
				r.logf("WARN", "config fetch failed (attempt %d): %v — retrying in %s", fails, err, next)
			} else {
				if fails > 0 {
					r.logf("INFO", "config fetch recovered after %d failed attempt(s)", fails)
				}
				fails = 0
				next = cfg.ConfigEvery()
			}
		} else {
			fails = 0
		}
		timer.Reset(next)
	}
}

// configRetryBase is the first retry delay after a failed fetch.
const configRetryBase = time.Minute

// nextFetchDelay says how long to wait before trying again. fails counts
// consecutive failures; 0 means the last attempt succeeded.
//
// A failed fetch used to wait out the whole interval, so a machine installed
// with a bad feed URL — or while the config server was down — sat unconfigured
// for an hour with nothing proxied, which looks from outside like a product
// that does not work. Retry within a minute instead, then back off to the
// configured interval so a server that is down for a day is not hammered.
// ConfigEvery floors at a minute, so the first retry is never longer than the
// interval itself.
func nextFetchDelay(interval time.Duration, fails int) time.Duration {
	if fails <= 0 {
		return interval
	}
	d := configRetryBase
	for i := 1; i < fails && d < interval; i++ {
		d *= 2
	}
	if d > interval {
		d = interval
	}
	return d
}

// fetchConfig pulls the remote config, verifies it (signature when required),
// validates it, and writes socksit.yaml when it differs — preserving the local
// config_source so managed mode can't disable or lock itself.
func (r *Runtime) fetchConfig(ctx context.Context) (configFetchResult, error) {
	cfg := r.lenientConfig()
	res := configFetchResult{Managed: cfg.ConfigManaged(), URL: cfg.ConfigSource.URL, Signed: cfg.ConfigSigned(), Interval: cfg.ConfigSource.Interval}
	if !cfg.ConfigManaged() {
		r.lastConfig.Store(&res)
		return res, nil
	}
	// Reach the feed per config_source.proxy — direct by default. The config server
	// is usually inside the perimeter, so it must NOT tunnel through the SOCKS proxy
	// it configures (that fails for e.g. a loopback URL).
	client, err := r.buildProxyClient(cfg.ConfigSource.Proxy, cfg)
	if err != nil {
		res.Error = err.Error()
		r.lastConfig.Store(&res)
		return res, err
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var body []byte
	if cfg.ConfigSigned() && strings.TrimSpace(cfg.ConfigSource.PubKey) != "" {
		body, err = fetchSignedBytes(cctx, client, cfg.ConfigSource.URL, cfg.ConfigSource.PubKey, 1<<20, 64<<10)
	} else {
		body, err = httpGetBytes(cctx, client, cfg.ConfigSource.URL, 1<<20)
	}
	if err != nil {
		res.Error = err.Error()
		r.lastConfig.Store(&res)
		return res, err
	}
	if cfg.ConfigSigned() {
		if strings.TrimSpace(cfg.ConfigSource.PubKey) == "" {
			err := errors.New("config_source.signed is on but no trusted key (pubkey) is set")
			res.Error = err.Error()
			r.lastConfig.Store(&res)
			return res, err
		}
	}
	var newCfg *config.Config
	if cfg.MergeMode() == config.MergeOverride {
		newCfg, err = mergeManagedConfig(cfg, body)
	} else {
		if newCfg, err = config.Parse(body); err == nil {
			newCfg.ConfigSource = cfg.ConfigSource // keep local policy
			newCfg.ManagedApps = nil               // replace mode has no separate managed sets
			newCfg.ManagedSubnets = nil
		}
	}
	if err != nil {
		res.Error = "remote config is invalid: " + err.Error()
		r.lastConfig.Store(&res)
		return res, err
	}

	// Preserve client-local channel policy the routing feed doesn't carry (so
	// replace mode doesn't reset update.* to defaults), then apply any signed
	// migration (server moved / update channel / key rotation).
	newCfg.Update = cfg.Update
	newCfg.ConfigSource = cfg.ConfigSource
	newCfg.Log = cfg.Log // log verbosity is a local diagnostic choice, not server-forced
	// Client-local switches: the feed never carries them, and replace mode must
	// not silently reset them to defaults.
	newCfg.ShowTray = cfg.ShowTray
	newCfg.ProxyAll = cfg.ProxyAll
	keepLocalNetworkFacts(newCfg, cfg, body)
	// Fields the feed actually carries (kill_switch / proxy.udp) are server-forced;
	// record them so the panel can lock those toggles. Absent = user-defined.
	newCfg.ConfigSource.Locked = lockedFromFeed(body)
	if cfg.ConfigSigned() && strings.TrimSpace(cfg.ConfigSource.PubKey) != "" {
		if mig, ok := r.fetchMigrate(cctx, client, cfg); ok {
			applyMigrate(newCfg, mig, cfg)
		}
	}
	if err := newCfg.Validate(); err != nil {
		res.Error = "migration produced an invalid config: " + err.Error()
		r.lastConfig.Store(&res)
		return res, err
	}

	newBytes, err := yaml.Marshal(newCfg)
	if err != nil {
		res.Error = err.Error()
		r.lastConfig.Store(&res)
		return res, err
	}
	if curBytes, _ := yaml.Marshal(cfg); !bytes.Equal(newBytes, curBytes) {
		if err := os.WriteFile(r.configPath(), newBytes, 0o600); err != nil {
			res.Error = err.Error()
			r.lastConfig.Store(&res)
			return res, err
		}
		res.Changed = true
		r.logf("INFO", "config: applied managed config from %s", cfg.ConfigSource.URL)
		r.signalRestart() // in addition to the file watcher
	}
	res.Fetched = time.Now().UTC().Format(time.RFC3339)
	r.lastConfig.Store(&res)
	return res, nil
}

// keepLocalNetworkFacts carries over the settings that describe THIS machine's
// network rather than fleet policy, so replace mode does not silently reset them
// to defaults on the next refresh. Both have already cost real downtime:
//
//   - bypass_cidrs is the router in front of this machine (a FakeIP router hands
//     out addresses only it understands). The feed never carries it, so it is
//     always kept; resetting it black-holes that traffic within the hour, looking
//     exactly like "nothing changed and it stopped working".
//   - direct_domains may come from the feed. When it does not — an older server,
//     or the field left empty — the local list stays: it is where a user puts the
//     endpoint that refuses the proxy's address, and losing it re-breaks the app.
//   - dns.openconnect_domains describes this client's VPN search zones. A fleet
//     feed cannot determine which TAP adapter owns them, so always keep the
//     local list, including when the feed uses override mode.
func keepLocalNetworkFacts(newCfg, local *config.Config, body []byte) {
	newCfg.BypassCIDRs = local.BypassCIDRs
	newCfg.DNS.OpenConnectDomains = append([]string(nil), local.DNS.OpenConnectDomains...)
	if !feedHasKey(body, "direct_domains") {
		newCfg.DirectDomains = local.DirectDomains
	}
}

// feedHasKey reports whether the feed body sets a top-level key at all, which is
// how "the server says nothing about this" is told apart from "the server says
// it is empty".
func feedHasKey(body []byte, key string) bool {
	var m map[string]any
	if yaml.Unmarshal(body, &m) != nil {
		return false
	}
	_, ok := m[key]
	return ok
}

// mergeManagedConfig applies the remote config as an OVERRIDE onto the current
// local config: only the keys the remote actually specifies (recursing into
// nested maps) replace local values; everything the remote omits keeps its local
// value. The app lists are unioned instead of replaced — the user's own apps are
// preserved and the remote's apps are mirrored into managed_apps, which
// EffectiveApps combines at generate time. The local config_source policy is
// preserved so the feed can't reconfigure or lock itself.
func mergeManagedConfig(local *config.Config, remoteBody []byte) (*config.Config, error) {
	var remoteMap map[string]any
	if err := yaml.Unmarshal(remoteBody, &remoteMap); err != nil {
		return nil, err
	}
	if len(remoteMap) == 0 {
		return nil, errors.New("remote config is empty")
	}
	localBytes, err := yaml.Marshal(local)
	if err != nil {
		return nil, err
	}
	var localMap map[string]any
	if err := yaml.Unmarshal(localBytes, &localMap); err != nil {
		return nil, err
	}
	if localMap == nil {
		localMap = map[string]any{}
	}
	merged := deepMerge(localMap, remoteMap)
	// App lists union rather than replace: keep the user's own apps, and mirror the
	// remote's apps into managed_apps (EffectiveApps combines them at generate time).
	merged["apps"] = localMap["apps"]
	if ra, ok := remoteMap["apps"]; ok {
		merged["managed_apps"] = ra
	} else {
		merged["managed_apps"] = localMap["managed_apps"]
	}
	// direct_subnets union the same way: keep the user's own, mirror the feed's
	// into managed_subnets (EffectiveSubnets combines them at generate time).
	merged["direct_subnets"] = localMap["direct_subnets"]
	if rs, ok := remoteMap["direct_subnets"]; ok {
		merged["managed_subnets"] = rs
	} else {
		merged["managed_subnets"] = localMap["managed_subnets"]
	}
	// direct_domains union the same way. Absent from the feed keeps whatever the
	// client already had from it, so an older server simply contributes nothing.
	merged["direct_domains"] = localMap["direct_domains"]
	if rd, ok := remoteMap["direct_domains"]; ok {
		merged["managed_domains"] = rd
	} else {
		merged["managed_domains"] = localMap["managed_domains"]
	}
	// Preserve the local managed-config policy (URL, key, interval, merge mode).
	merged["config_source"] = localMap["config_source"]

	mergedBytes, err := yaml.Marshal(merged)
	if err != nil {
		return nil, err
	}
	return config.Parse(mergedBytes)
}

// deepMerge returns a copy of base with patch applied: keys present in patch
// override base, recursing into nested maps; keys absent from patch keep their
// base value.
func deepMerge(base, patch map[string]any) map[string]any {
	out := make(map[string]any, len(base))
	for k, v := range base {
		out[k] = v
	}
	for k, pv := range patch {
		if bv, ok := out[k]; ok {
			if bm, ok1 := bv.(map[string]any); ok1 {
				if pm, ok2 := pv.(map[string]any); ok2 {
					out[k] = deepMerge(bm, pm)
					continue
				}
			}
		}
		out[k] = pv
	}
	return out
}

// migrateInstr is the signed migrate.yaml sidecar: channel changes proposed by
// the managed server.
type migrateInstr struct {
	ConfigURL      string `yaml:"config_url"`
	Merge          string `yaml:"merge"`
	PubKey         string `yaml:"pubkey"`
	UpdateEndpoint string `yaml:"update_endpoint"`
	UpdateChannel  string `yaml:"update_channel"`
	UpdateMode     string `yaml:"update_mode"`
}

// lockedFromFeed lists the fields the routing feed carries that the client treats
// as server-forced (read-only in the panel): kill_switch and proxy.udp. Presence
// in the feed means forced; absence means user-defined.
func lockedFromFeed(body []byte) []string {
	var m map[string]any
	if yaml.Unmarshal(body, &m) != nil {
		return nil
	}
	var locked []string
	if _, ok := m["kill_switch"]; ok {
		locked = append(locked, "kill_switch")
	}
	if p, ok := m["proxy"].(map[string]any); ok {
		if _, ok := p["udp"]; ok {
			locked = append(locked, "udp")
		}
	}
	return locked
}

// migrateURLFrom derives the migrate.yaml URL from the config feed URL (same
// directory, filename migrate.yaml).
func migrateURLFrom(u string) string {
	if i := strings.LastIndex(u, "/"); i >= 0 {
		return u[:i+1] + "migrate.yaml"
	}
	return u + "/migrate.yaml"
}

// fetchMigrate best-effort loads and verifies the migrate sidecar. A missing
// sidecar (404) means "no migration" and is not logged: it is the normal state
// of a profile, seen on every refresh. A present-but-unverifiable sidecar is
// ignored (never applied) rather than failing the whole config fetch, and that
// is logged, as is a server that could not answer.
func (r *Runtime) fetchMigrate(ctx context.Context, client *http.Client, cfg *config.Config) (migrateInstr, bool) {
	migURL := migrateURLFrom(cfg.ConfigSource.URL)
	body, err := fetchSignedBytes(ctx, client, migURL, cfg.ConfigSource.PubKey, 64<<10, 8<<10)
	if err != nil {
		if !sidecarAbsent(err, migURL) {
			r.logf("WARN", "config: migrate sidecar unavailable or unverifiable — ignoring: %v", err)
		}
		return migrateInstr{}, false
	}
	var m migrateInstr
	if err := yaml.Unmarshal(body, &m); err != nil {
		return migrateInstr{}, false
	}
	return m, true
}

// sidecarAbsent reports whether err is the server saying that migURL itself does
// not exist. A 404 for the signature of a sidecar that IS there is a different
// thing — a sidecar nobody signed — and does not count.
func sidecarAbsent(err error, migURL string) bool {
	var se *httpStatusError
	return errors.As(err, &se) && se.Code == http.StatusNotFound && se.URL == migURL
}

// applyMigrate applies a verified migration to c: config_source.url and update.*
// change automatically (still guarded by the pinned key / the baked update key);
// a pubkey rotation is NOT applied — it is stashed as pending for admin approval,
// unless the admin already declined that exact key.
func applyMigrate(c *config.Config, m migrateInstr, local *config.Config) {
	if u := strings.TrimSpace(m.ConfigURL); u != "" {
		c.ConfigSource.URL = u
	}
	if mm := strings.TrimSpace(m.Merge); mm != "" {
		c.ConfigSource.Merge = mm
	}
	if e := strings.TrimSpace(m.UpdateEndpoint); e != "" {
		c.Update.Endpoint = e
	}
	if ch := strings.TrimSpace(m.UpdateChannel); ch != "" {
		c.Update.Channel = ch
	}
	if md := strings.TrimSpace(m.UpdateMode); md != "" {
		c.Update.Mode = md
	}
	if pk := strings.TrimSpace(m.PubKey); pk != "" &&
		pk != local.ConfigSource.PubKey && pk != local.ConfigSource.DeclinedPubKey {
		c.ConfigSource.PendingPubKey = pk
	}
}

// httpStatusError is a response that came back with a status other than 200. It
// is a type so that a caller can tell "the server says there is no such file"
// from every other way a GET can fail.
type httpStatusError struct {
	URL  string
	Code int
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.URL, e.Code) }

func httpGetBytes(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	body, _, err := httpGetBytesWithSignature(ctx, client, url, limit)
	return body, err
}

// fetchSignedBytes accepts a signature delivered with the exact YAML response.
// Legacy servers only have a separate .sig URL; a bounded retry handles a
// publication between their two GETs. An invalid in-response signature never
// falls back to the weaker two-request path.
func fetchSignedBytes(ctx context.Context, client *http.Client, url, pubKey string, bodyLimit, sigLimit int64) ([]byte, error) {
	for attempt := 0; attempt < 2; attempt++ {
		body, headerSig, err := httpGetBytesWithSignature(ctx, client, url, bodyLimit)
		if err != nil {
			return nil, err
		}
		if headerSig != "" {
			if err := updates.VerifyWithKeyB64(body, headerSig, pubKey); err != nil {
				return nil, fmt.Errorf("response signature: %w", err)
			}
			return body, nil
		}
		sig, err := httpGetBytes(ctx, client, url+".sig", sigLimit)
		if err != nil {
			return nil, fmt.Errorf("signature: %w", err)
		}
		if err := updates.VerifyWithKeyB64(body, string(sig), pubKey); err == nil {
			return body, nil
		} else if attempt == 1 {
			return nil, fmt.Errorf("signature: %w", err)
		}
	}
	return nil, errors.New("signature verification failed")
}

func httpGetBytesWithSignature(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", &httpStatusError{URL: url, Code: resp.StatusCode}
	}
	sig := resp.Header.Get("X-SocksIt-Signature")
	if len(sig) > 1024 {
		return nil, "", errors.New("response signature header is too large")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, "", err
	}
	if int64(len(body)) > limit {
		return nil, "", errors.New("response body is too large")
	}
	return body, sig, nil
}
