// Package config defines the SocksIt user-facing YAML configuration and its
// validation. This is the WHAT the user edits; internal/singbox turns it into a
// sing-box config.json (the HOW the engine consumes).
package config

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
)

// Mode selects how the app list is interpreted.
const (
	ModeAllowlist = "allowlist" // only listed apps go through the proxy
	ModeBlocklist = "blocklist" // everything goes through the proxy except listed apps
)

// Merge modes for the managed-config feed.
const (
	MergeReplace  = "replace"  // remote config fully replaces the local one (default)
	MergeOverride = "override" // remote overrides only specified fields; app lists union
)

// Config is the parsed socksit.yaml.
type Config struct {
	Proxy Proxy    `yaml:"proxy"`
	Apps  []string `yaml:"apps"`
	// DirectSubnets are destination CIDRs that always bypass the proxy (go
	// direct), even for proxied apps — e.g. LAN ranges 192.168.1.0/24,
	// 172.16.0.0/16. Private ranges are already direct via ip_is_private; this
	// is for arbitrary user-chosen subnets (most useful in greedy mode).
	DirectSubnets []string `yaml:"direct_subnets"`
	// ExtraDirectDomains is filled in by the service, not by the file: names it
	// detected must stay off fake-ip (VPN gateways — see vpnGatewayHosts). Kept
	// apart from DirectDomains so it is never written back to socksit.yaml and
	// never survives the machine it was detected on.
	ExtraDirectDomains []string `yaml:"-"`
	// VPNDNSRoutes is populated at runtime from an active OpenConnect/TAP
	// adapter. It is not persisted or accepted from managed configuration.
	VPNDNSRoutes []VPNDNSRoute `yaml:"-"`
	// DirectDomains are names that must never go through the proxy — the
	// name-space counterpart of DirectSubnets. Each entry does two things: the
	// name is exempt from fake-ip (so the app connects to its real address) and
	// the connection is routed direct even for a proxied app.
	//
	// Both halves are needed. With a fake-ip the connection carries the NAME, so
	// an IP rule (DirectSubnets, ip_is_private) cannot match it — a destination
	// can only be exempted by name. Use this for intranet names that must resolve
	// and route on the local network, and for endpoints that refuse the proxy's
	// egress IP while working fine directly.
	//
	// A leading dot matches subdomains only (".corp.local"); a bare name matches
	// itself and everything under it ("agent-gw.example.com"). Absent (nil) = the
	// built-in defaults (see DefaultDirectDomains); an explicit empty list
	// disables them.
	DirectDomains []string `yaml:"direct_domains"`
	// BypassCIDRs are destination ranges kept OUT of the TUN entirely: they are
	// emitted as the TUN's route-exclusions, so the OS installs more-specific
	// routes that win over SocksIt's default route (longest-prefix match beats /0
	// regardless of metric) and the packets leave via the physical gateway.
	//
	// This differs from DirectSubnets: those enter the TUN and are then routed to
	// the direct outbound. That is fine for real destinations, but NOT for a
	// router-side FakeIP range (e.g. OpenWrt + Podkop/sing-box hands out
	// 198.18.0.0/15 synthetic addresses) — such a packet only means something to
	// the router that invented it, so it must never enter our tunnel at all.
	//
	// Absent (nil) = the built-in defaults (see DefaultBypassCIDRs); an explicit
	// empty list disables them.
	BypassCIDRs []string `yaml:"bypass_cidrs"`
	Mode        string   `yaml:"mode"`
	// Coexistence is deprecated: the single capture mode makes it meaningless. It
	// is still accepted (so old files parse) but cleared on load and never emitted.
	Coexistence string `yaml:"coexistence,omitempty"`
	// KillSwitch true (default) = proxied apps are cut off while the tunnel is
	// down (per-app, via fake-ip unreachability). false = fail-open (proxied
	// apps fall back to direct). Consumed by the supervisor (netstate), not the
	// generated engine config — see plan KTD4.
	KillSwitch *bool `yaml:"kill_switch"`
	// ShowTray controls the notification-area icon. true (default) = while the
	// service is installed it keeps a tray running; false = no tray is launched
	// and a running one exits. Consumed by the service tray-keeper and the tray
	// itself, not the engine. See internal/service/traykeeper_windows.go.
	ShowTray *bool `yaml:"show_tray"`
	// ProxyAll routes EVERYTHING through the proxy and ignores the app list
	// (bypass_cidrs and direct_subnets still apply). It is a client-local switch:
	// like show_tray it is never taken from a managed feed, so an operator cannot
	// turn a machine into a full tunnel remotely.
	ProxyAll *bool   `yaml:"proxy_all"`
	DNS      DNS     `yaml:"dns"`
	Control  Control `yaml:"control"`
	// Log controls diagnostic verbosity. Level is a client-local preference
	// (error|warn|info|debug|trace, default warn), preserved across managed
	// fetches so raising it for troubleshooting is not undone by the next feed.
	Log    Log    `yaml:"log"`
	Update Update `yaml:"update"`
	// ConfigSource optionally pulls this config from a URL (managed config). It is
	// a client-local policy and is preserved across remote fetches (a fetched
	// config cannot change it), so managed mode can't lock or unlock itself.
	ConfigSource ConfigSource `yaml:"config_source"`
	// ManagedApps is the app list contributed by the managed feed in "override"
	// merge mode. It is maintained by the service (mirrors the remote's apps) and
	// is combined with the user's own Apps for the effective routing set — see
	// EffectiveApps. Not meant to be hand-edited. Empty/absent in replace mode.
	ManagedApps []string `yaml:"managed_apps,omitempty"`
	// ManagedSubnets is the same idea for direct_subnets: in override mode the
	// feed's subnets are kept here and unioned with the user's own DirectSubnets
	// (see EffectiveSubnets). Empty/absent in replace mode.
	ManagedSubnets []string `yaml:"managed_subnets,omitempty"`
	// ManagedDomains is the same for direct_domains: names the feed says must
	// never go through the proxy. Kept separate from the user's own list so
	// clearing the field on the server clears exactly the feed's contribution.
	ManagedDomains []string `yaml:"managed_domains,omitempty"`
	// CachePath is where the engine persists its state (notably the fake-ip
	// table). Runtime-only: set by the service from its data dir, never read from
	// or written to the YAML.
	CachePath string `yaml:"-"`
	// EngineVersion is the version of the engine the generated config is for, when
	// that is not the one this build pins. Runtime-only: the service sets it while
	// it still runs the engine of the previous release (see singbox.Generate);
	// empty means the pinned engine.
	EngineVersion string `yaml:"-"`
}

// ConfigSource describes an optional remote config feed. Because a remote config
// decides where traffic goes (proxy address, apps, direct subnets), it is
// signature-verified by default (Ed25519, same key as updates).
type ConfigSource struct {
	// URL of the config YAML; empty = use the local config (default).
	URL string `yaml:"url"`
	// Interval is a Go duration between refreshes (min 1m); also fetched on start.
	Interval string `yaml:"interval"`
	// Signed requires a matching <url>.sig; true (default) is strongly recommended.
	Signed *bool `yaml:"signed"`
	// Merge selects how the fetched config is applied: "replace" (default) swaps
	// the whole local config for the remote one; "override" applies only the fields
	// the remote actually specifies and keeps local values for the rest, and unions
	// the app lists (remote apps + the user's own apps). See MergeMode/EffectiveApps.
	Merge string `yaml:"merge,omitempty"`
	// PubKey is the base64 Ed25519 public key that verifies the feed's signature.
	// It is provisioned by the operator (NOT the app author): each deployment runs
	// its own signed config channel with its own key. Generate a pair with
	// `mksign genkey`, put the public half here, sign configs with the private half.
	// It is preserved across remote fetches, so a hostile server can't replace it.
	PubKey string `yaml:"pubkey"`
	// Proxy selects how the FEED itself is reached: "" (direct, default) | system |
	// use-socks | socks5://host:port | http://host:port. It defaults to direct
	// because the config server usually lives inside the perimeter — the feed must
	// NOT tunnel through the very SOCKS proxy it is configuring (that fails, e.g.
	// a loopback URL). Separate from update.proxy on purpose.
	Proxy string `yaml:"proxy,omitempty"`
	// PendingPubKey is a trusted-key rotation the managed server proposed (via a
	// signed migrate sidecar) that is awaiting local admin approval. A key change
	// moves the root of trust, so it is never applied automatically — the panel
	// surfaces it for Accept/Decline. Empty when nothing is pending.
	PendingPubKey string `yaml:"pending_pubkey,omitempty"`
	// DeclinedPubKey is a proposed rotation the admin declined; the client stops
	// re-prompting for that exact key until the server proposes a different one.
	DeclinedPubKey string `yaml:"declined_pubkey,omitempty"`
	// Locked lists config fields the managed feed forces (currently "kill_switch"
	// and/or "udp"). Client-local, re-derived from the feed on each fetch; the
	// panel greys out and disables those toggles so the user can't override a
	// server-forced value. Empty when the server leaves them user-defined.
	Locked []string `yaml:"locked,omitempty"`
}

// Update modes.
const (
	UpdateOff    = "off"
	UpdateNotify = "notify"
	UpdateAuto   = "auto"
)

// Update controls in-app update checks. Trust is anchored on an Ed25519-signed
// manifest (public key compiled into the binary), so the endpoint/transport are
// untrusted. See docs/update-design.md.
type Update struct {
	// Endpoint is the base URL of the release channel. If empty it is backfilled
	// with the built-in default (the project's GitHub releases) so updates work out
	// of the box; to disable update checks set mode: off. Override for a fork/mirror.
	// GitHub: https://github.com/<owner>/<repo>/releases/latest/download
	Endpoint string `yaml:"endpoint"`
	// Channel selects the manifest name (stable -> manifest.json, else manifest-<channel>.json).
	Channel string `yaml:"channel"`
	// Mode: off | notify | auto.
	Mode string `yaml:"mode"`
	// CheckInterval is a Go duration, e.g. "24h" (min 1h).
	CheckInterval string `yaml:"check_interval"`
	// Proxy: "" (direct) | "system" | "use-socks" | "socks5://host:port" | "http://host:port".
	Proxy string `yaml:"proxy"`
}

// Proxy is the upstream SOCKS5 server.
type Proxy struct {
	Address  string `yaml:"address"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	// UDP enables UDP ASSOCIATE on the outbound. Defaults to true; if the server
	// lacks UDP the engine simply has no UDP path (see plan R13).
	UDP *bool `yaml:"udp"`
	// Interface optionally pins the local network adapter used to DIAL the SOCKS
	// server, by name (e.g. "Ethernet 2"). Needed when the proxy is reachable only
	// via a split-tunnel VPN (e.g. Cisco AnyConnect): otherwise sing-box's
	// auto_detect_interface binds the dial to the physical default interface and it
	// times out. Empty (default) = auto-resolved at runtime from the OS route to the
	// proxy; a domain proxy is not auto-resolved. Client-local, never fed remotely.
	Interface string `yaml:"interface,omitempty"`
}

// DefaultFakeIPv4 is SocksIt's own fake-ip range: 198.18.0.0/15, the same
// well-trodden default sing-box, mihomo and clash use. It is deliberately NOT
// bypassed by default (see DefaultBypassCIDRs) — these addresses only ever mean
// something inside our own tunnel.
//
// Changing this range is inherently breaking: every address an app has already
// resolved and cached becomes meaningless, so its traffic dies until the app is
// restarted. Do not move it on users' behalf.
const DefaultFakeIPv4 = "198.18.0.0/15"

// RouterFakeIPv4 is the range a ROUTER hands out when it proxies transparently
// via FakeIP (OpenWrt + Podkop/sing-box, mihomo, clash all default to it — the
// same range we use ourselves, hence the conflict). Such an address is
// meaningful only to the router that minted it, so on those setups it must be
// bypassed — and our own fake-ip must then move out of the way. That pair is an
// opt-in: see AltFakeIPv4 and docs/README "Совместимость с роутерными прокси".
const RouterFakeIPv4 = "198.18.0.0/15"

// AltFakeIPv4 is the recommended fake-ip range when 198.18.0.0/15 is taken by a
// FakeIP router: 240.0.0.0/4 (RFC 1112 Class E) is reserved and never routed on
// the real Internet. Some Windows builds have historically treated Class E as
// martian, so it is offered as the documented alternative rather than imposed as
// a default.
const AltFakeIPv4 = "240.0.0.0/15"

// DefaultBypassCIDRs are the ranges excluded from the TUN out of the box. Only
// addresses that can never be a real proxied destination are listed:
// loopback, link-local, multicast and broadcast.
//
// RouterFakeIPv4 is intentionally absent. Bypassing it is right only when a
// FakeIP router is in play, and it forces our own fake-ip range to move — a
// breaking change for every app holding a cached address. Users on such a router
// opt in explicitly (bypass_cidrs + dns.fakeip_v4), which Validate guides.
//
// RFC 1918 ranges are not listed here: LAN traffic must still reach the LAN, and
// it is already kept off the proxy by the ip_is_private route rule plus the
// default direct_subnets.
// legacyDefaultBypassCIDRs is the bypass list 0.2.6/0.2.7 shipped as their
// default. Those releases persisted it into socksit.yaml verbatim, so a config
// carrying exactly this set (together with the Class E fake-ip they also forced)
// is machine-written, not a deliberate FakeIP-router setup — see applyDefaults.
var legacyDefaultBypassCIDRs = []string{
	RouterFakeIPv4,
	"127.0.0.0/8",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"255.255.255.255/32",
}

var DefaultBypassCIDRs = []string{
	"127.0.0.0/8",
	"169.254.0.0/16",
	"224.0.0.0/4",
	"255.255.255.255/32",
}

// DefaultDirectDomains are the names kept off the proxy out of the box: mDNS and
// intranet suffixes, whose real address decides how they are routed (LAN stays
// LAN), plus Windows' connectivity probes. The probes are here because fake-ip is
// handed out machine-wide: NCSI compares the answer for dns.msftncsi.com against
// a fixed address, so a synthetic one makes Windows doubt the connection and can
// flip it into "no internet"/captive-portal mode. Add your corporate suffix here
// if internal hosts are reached by name.
// legacyDefaultDirectDomains is the list the first build of this feature shipped,
// before fake-ip went machine-wide made Windows' probes matter. That build wrote
// it into socksit.yaml verbatim, so a config carrying exactly this set is
// machine-written rather than a deliberate choice — see applyDefaults.
var legacyDefaultDirectDomains = []string{".local", ".lan", ".internal", ".home.arpa"}

var DefaultDirectDomains = []string{
	".local", ".lan", ".internal", ".home.arpa",
	".msftncsi.com", ".msftconnecttest.com",
}

// VPNDNSRoute is an ephemeral split-DNS rule discovered from Windows adapters.
// DomainSuffix always starts with a dot. The server is dialled through Interface
// so sing-box's physical-default-interface detection cannot send it outside VPN.
type VPNDNSRoute struct {
	DomainSuffix string
	Server       string
	Interface    string
}

// DNS carries the fake-ip range for the (IPv4-only) datapath.
type DNS struct {
	FakeIPv4 string `yaml:"fakeip_v4"`
	// OpenConnectDomains supplements DNS suffixes published by OpenConnect GUI.
	// Use it when the VPN assigns DNS servers but does not publish its split-DNS
	// suffixes on the Windows adapter (for example: [.corp.example]).
	OpenConnectDomains []string `yaml:"openconnect_domains,omitempty"`
	// FakeIPAll (default true) hands a fake-ip to EVERY name lookup instead of
	// only the proxied apps' ones. Selecting by process at DNS time does not work
	// on Windows: the query is sent by the DNS Client service, not by the
	// application, so a process rule never matches and proxied apps ended up
	// resolving through the local resolver — a leak that also picked CDN nodes
	// near the user instead of near the proxy, and returned split-horizon
	// addresses unreachable from it. With a fake-ip the name travels to the proxy
	// and is resolved at its egress; routing still decides proxy vs direct per
	// process, and direct traffic is re-resolved locally by the direct outbound.
	//
	// Turning it off restores the old per-process DNS rules.
	FakeIPAll *bool `yaml:"fakeip_all"`
	// LegacyDirectDomains is the pre-release home of the top-level DirectDomains
	// key (it turned out to govern routing as much as DNS). Still read so a config
	// written by that build keeps its setting; migrated on load and never emitted.
	LegacyDirectDomains []string `yaml:"direct_domains,omitempty"`
	// FakeIPv6 is deprecated: the datapath is IPv4-only (the TUN has no v6
	// address, so v6 stays native). Still accepted so old files parse, but it is
	// cleared on load and never used or re-emitted.
	FakeIPv6 string `yaml:"fakeip_v6,omitempty"`
}

// Control is the local management surface.
type Control struct {
	// ClashAPI is the engine's Clash API listen address (loopback only). Used by
	// the stats window. Must not be a non-loopback address.
	ClashAPI string `yaml:"clash_api"`
}

// Log holds logging preferences. Level maps to the sing-box engine log level and
// also governs how much the service itself writes to socksit.log.
type Log struct {
	// Level: error | warn (default) | info | debug | trace.
	Level string `yaml:"level"`
}

// Default returns a config populated with the first-run defaults: empty
// allowlist (nothing proxied until the user adds apps), greedy capture,
// kill-switch on.
func Default() *Config {
	on := true
	udp := true
	tray := true
	signed := true
	return &Config{
		Proxy: Proxy{Port: 1080, UDP: &udp},
		Apps:  []string{},
		// Loopback and private (RFC 1918) ranges bypass the proxy by default —
		// loopback and LAN traffic should stay direct out of the box.
		DirectSubnets: []string{"127.0.0.1/32", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"},
		DirectDomains: append([]string(nil), DefaultDirectDomains...),
		BypassCIDRs:   append([]string(nil), DefaultBypassCIDRs...),
		Mode:          ModeAllowlist,
		KillSwitch:    &on,
		ShowTray:      &tray,
		DNS:           DNS{FakeIPv4: DefaultFakeIPv4},
		Control:       Control{ClashAPI: "127.0.0.1:9797"},
		Log:           Log{Level: "warn"},
		Update: Update{
			Endpoint:      "https://github.com/spot94/socksit/releases/latest/download",
			Channel:       "stable",
			Mode:          UpdateNotify,
			CheckInterval: "24h",
			Proxy:         "use-socks",
		},
		ConfigSource: ConfigSource{Interval: "1h", Signed: &signed, Merge: MergeOverride},
	}
}

// ConfigManaged reports whether the config is pulled from a remote URL.
func (c *Config) ConfigManaged() bool { return strings.TrimSpace(c.ConfigSource.URL) != "" }

// IsLocked reports whether the managed feed forces the named field (e.g.
// "kill_switch", "udp"), which the panel presents read-only.
func (c *Config) IsLocked(field string) bool {
	for _, f := range c.ConfigSource.Locked {
		if f == field {
			return true
		}
	}
	return false
}

// ConfigSigned reports the effective signature requirement (default true).
func (c *Config) ConfigSigned() bool { return c.ConfigSource.Signed == nil || *c.ConfigSource.Signed }

// MergeMode reports the effective managed-config merge mode (default override —
// clients keep their own apps/subnets unless the config explicitly says replace).
func (c *Config) MergeMode() string {
	if strings.EqualFold(strings.TrimSpace(c.ConfigSource.Merge), MergeReplace) {
		return MergeReplace
	}
	return MergeOverride
}

// EffectiveApps is the app list the engine actually routes. Normally it is just
// Apps; under a managed feed in "override" mode it is the union of the user's own
// Apps and the feed-provided ManagedApps (case-insensitive dedupe, user first).
func (c *Config) EffectiveApps() []string {
	if c.ConfigManaged() && c.MergeMode() == MergeOverride {
		return dedupeList(c.Apps, c.ManagedApps)
	}
	return c.Apps
}

// EffectiveSubnets is the direct-subnet list the engine routes: normally just
// DirectSubnets, but under a managed feed in "override" mode it is the union of
// the user's own DirectSubnets and the feed-provided ManagedSubnets.
func (c *Config) EffectiveSubnets() []string {
	if c.ConfigManaged() && c.MergeMode() == MergeOverride {
		return dedupeList(c.DirectSubnets, c.ManagedSubnets)
	}
	return c.DirectSubnets
}

// EffectiveBypassCIDRs is the list of ranges to keep out of the TUN: the
// configured list, or the built-in defaults when the key is absent. An explicit
// empty list (bypass_cidrs: []) disables the defaults and returns nothing.
func (c *Config) EffectiveBypassCIDRs() []string {
	if c.BypassCIDRs == nil {
		return append([]string(nil), DefaultBypassCIDRs...)
	}
	return trimNonEmpty(c.BypassCIDRs)
}

// IsBypassed reports whether ip falls in any effective bypass range — the
// predicate behind "this destination must not enter the tunnel".
func (c *Config) IsBypassed(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range c.EffectiveBypassCIDRs() {
		_, n, err := net.ParseCIDR(strings.TrimSpace(cidr))
		if err != nil {
			continue // validated on load; skip junk defensively
		}
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// trimNonEmpty trims each entry and drops empties, preserving order.
func trimNonEmpty(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// sameCIDRSet reports whether two CIDR lists hold the same entries, ignoring
// order, surrounding space and duplicates.
func sameCIDRSet(a, b []string) bool {
	norm := func(in []string) map[string]bool {
		m := make(map[string]bool, len(in))
		for _, s := range in {
			if s = strings.TrimSpace(s); s != "" {
				m[s] = true
			}
		}
		return m
	}
	ma, mb := norm(a), norm(b)
	if len(ma) != len(mb) {
		return false
	}
	for k := range ma {
		if !mb[k] {
			return false
		}
	}
	return true
}

// bypasses reports whether cidr is in the effective bypass list (exact match).
func (c *Config) bypasses(cidr string) bool {
	for _, s := range c.EffectiveBypassCIDRs() {
		if strings.TrimSpace(s) == cidr {
			return true
		}
	}
	return false
}

// DemoteIfUnmanaged normalizes a config that has left managed mode — i.e.
// config_source.url is empty but channel state lingers. It drops the
// feed-contributed managed_apps/managed_subnets (Drop policy: only the user's
// own apps/subnets survive) and clears the config_source trust/lock state
// (pubkey, pending/declined key, locked), so stale server-forced toggles no
// longer freeze in the panel and no dead trust anchor remains. It returns
// whether it changed anything and is idempotent. A managed config (url set) is
// never touched.
func (c *Config) DemoteIfUnmanaged() bool {
	if strings.TrimSpace(c.ConfigSource.URL) != "" {
		return false
	}
	changed := false
	if len(c.ManagedApps) > 0 || len(c.ManagedSubnets) > 0 || len(c.ManagedDomains) > 0 {
		c.ManagedApps, c.ManagedSubnets, c.ManagedDomains = nil, nil, nil
		changed = true
	}
	cs := &c.ConfigSource
	if cs.PubKey != "" || cs.PendingPubKey != "" || cs.DeclinedPubKey != "" || len(cs.Locked) > 0 {
		cs.PubKey, cs.PendingPubKey, cs.DeclinedPubKey, cs.Locked = "", "", "", nil
		changed = true
	}
	return changed
}

// dedupeList concatenates lists dropping blanks and case-insensitive duplicates,
// preserving first-seen order.
func dedupeList(lists ...[]string) []string {
	seen := make(map[string]bool)
	var out []string
	for _, list := range lists {
		for _, a := range list {
			a = strings.TrimSpace(a)
			if a == "" {
				continue
			}
			k := strings.ToLower(a)
			if !seen[k] {
				seen[k] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// ConfigEvery is the effective refresh interval (default 1h, min 1m).
func (c *Config) ConfigEvery() time.Duration {
	d, err := time.ParseDuration(c.ConfigSource.Interval)
	if err != nil {
		return time.Hour
	}
	if d < time.Minute {
		return time.Minute
	}
	return d
}

// UpdatesEnabled reports whether periodic update checks should run.
func (c *Config) UpdatesEnabled() bool {
	return strings.TrimSpace(c.Update.Endpoint) != "" && c.Update.Mode != "" && c.Update.Mode != UpdateOff
}

// CheckEvery is the effective check interval (default 24h, min 1h).
func (c *Config) CheckEvery() time.Duration {
	d, err := time.ParseDuration(c.Update.CheckInterval)
	if err != nil {
		return 24 * time.Hour
	}
	if d < time.Hour {
		return time.Hour
	}
	return d
}

// KillSwitchOn reports the effective kill-switch setting (default true).
func (c *Config) KillSwitchOn() bool { return c.KillSwitch == nil || *c.KillSwitch }

// LogLevel reports the effective log level (default warn).
func (c *Config) LogLevel() string {
	if c.Log.Level == "" {
		return "warn"
	}
	return c.Log.Level
}

// ShowTrayEnabled reports the effective tray setting (default true, so configs
// written before this option keep showing the tray).
func (c *Config) ShowTrayEnabled() bool { return c.ShowTray == nil || *c.ShowTray }

// FakeIPForAll reports whether every lookup gets a fake-ip (default true).
func (c *Config) FakeIPForAll() bool { return c.DNS.FakeIPAll == nil || *c.DNS.FakeIPAll }

// ValidDomainEntry rejects input that cannot work as a name match: a CIDR, URL
// or wildcard pattern typed into direct_domains would silently match nothing.
func ValidDomainEntry(s string) error {
	e := strings.TrimSpace(s)
	if e == "" {
		return nil // blank entries are dropped, not an error
	}
	if strings.ContainsAny(e, " 	/:*?,") || strings.Contains(e, "..") {
		return fmt.Errorf("invalid name %q (expected e.g. agent-gw.example.com or .corp.local — no scheme, mask or wildcard)", s)
	}
	return nil
}

// NormalizeVPNSuffix turns a Windows connection-specific DNS suffix or a YAML
// override into a sing-box suffix match. Invalid values are ignored rather
// than becoming broad DNS rules for unrelated names.
func NormalizeVPNSuffix(raw string) string {
	s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return ""
		}
		for _, ch := range label {
			if (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '-' {
				return ""
			}
		}
	}
	return "." + s
}

// EffectiveDirectDomains is the configured never-proxied name list, or the
// built-in defaults when the key is absent. An explicit empty list exempts none.
func (c *Config) EffectiveDirectDomains() []string {
	own := c.DirectDomains
	if own == nil {
		own = DefaultDirectDomains
	}
	list := trimNonEmpty(own)
	if c.ConfigManaged() && c.MergeMode() == MergeOverride {
		list = dedupeList(list, c.ManagedDomains)
	}
	// Detected names are added even when the configured list is explicitly empty:
	// they are not a preference but a guard against breaking another tunnel.
	return dedupeList(list, c.ExtraDirectDomains)
}

// ProxyAllOn reports whether every application is proxied, ignoring the app
// list (default false).
func (c *Config) ProxyAllOn() bool { return c.ProxyAll != nil && *c.ProxyAll }

// UDPEnabled reports the effective proxy UDP setting (default true).
func (c *Config) UDPEnabled() bool { return c.Proxy.UDP == nil || *c.Proxy.UDP }

// applyDefaults fills zero-valued fields so a sparse YAML still yields a
// coherent config.
func (c *Config) applyDefaults() {
	d := Default()
	if c.Mode == "" {
		c.Mode = d.Mode
	}
	// Single capture mode: drop the deprecated coexistence field so it is not
	// re-emitted (any legacy value is ignored).
	c.Coexistence = ""
	if c.Proxy.Port == 0 {
		c.Proxy.Port = d.Proxy.Port
	}
	// dns.direct_domains -> direct_domains: adopt the old key rather than silently
	// dropping a setting, then stop emitting it.
	if c.DirectDomains == nil && c.DNS.LegacyDirectDomains != nil {
		c.DirectDomains = c.DNS.LegacyDirectDomains
	}
	c.DNS.LegacyDirectDomains = nil
	if c.DirectDomains == nil {
		c.DirectDomains = append([]string(nil), DefaultDirectDomains...)
	} else if sameCIDRSet(c.DirectDomains, legacyDefaultDirectDomains) {
		// Written by the build that shipped the first version of this list, not
		// chosen by anyone: bring it up to the current defaults so the Windows
		// connectivity probes stop getting a fake-ip. A list edited by hand differs
		// from that set and is left alone.
		c.DirectDomains = append([]string(nil), DefaultDirectDomains...)
	}
	// bypass_cidrs: absent = built-in defaults; an explicit empty list is honoured
	// (the user disabled them), so only nil is backfilled.
	if c.BypassCIDRs == nil {
		c.BypassCIDRs = append([]string(nil), DefaultBypassCIDRs...)
	}
	if c.DNS.FakeIPv4 == "" {
		c.DNS.FakeIPv4 = d.DNS.FakeIPv4
	} else if strings.TrimSpace(c.DNS.FakeIPv4) == AltFakeIPv4 {
		// 0.2.6/0.2.7 moved everyone to Class E and bypassed 198.18.0.0/15 by
		// default, stranding every address apps had already cached and putting the
		// fleet on an unverified range. Undo it — but only where the values are
		// clearly the ones those releases wrote, never a deliberate setup:
		//
		//   - bypass list untouched by the user (exactly their default set): it was
		//     persisted into socksit.yaml, so it looks identical to an opt-in and
		//     cannot be told apart by the presence of 198.18.0.0/15 alone. Drop the
		//     router range from it and restore our fake-ip.
		//   - router range not bypassed at all: nothing to undo but the range.
		//
		// Anything else (a hand-edited bypass list) is left alone.
		switch {
		case sameCIDRSet(c.BypassCIDRs, legacyDefaultBypassCIDRs):
			c.BypassCIDRs = append([]string(nil), DefaultBypassCIDRs...)
			c.DNS.FakeIPv4 = DefaultFakeIPv4
		case !c.bypasses(RouterFakeIPv4):
			c.DNS.FakeIPv4 = DefaultFakeIPv4
		}
	}
	// IPv4-only datapath: drop the deprecated fake-ip v6 range so it is not
	// re-emitted (any legacy value is ignored).
	c.DNS.FakeIPv6 = ""
	if c.Control.ClashAPI == "" {
		c.Control.ClashAPI = d.Control.ClashAPI
	}
	if c.Log.Level == "" {
		c.Log.Level = d.Log.Level
	}
	if c.Update.Endpoint == "" {
		// Backfill the release endpoint so updates work out of the box — a config
		// that omits it (first-run, hand-written, a preset) otherwise has updates
		// silently disabled. To actually disable checks, set mode: off.
		c.Update.Endpoint = d.Update.Endpoint
	}
	if c.Update.Channel == "" {
		c.Update.Channel = d.Update.Channel
	}
	if c.Update.Mode == "" {
		c.Update.Mode = d.Update.Mode
	}
	if c.Update.CheckInterval == "" {
		c.Update.CheckInterval = d.Update.CheckInterval
	}
	if c.ConfigSource.Interval == "" {
		c.ConfigSource.Interval = d.ConfigSource.Interval
	}
}

// Validate checks the config for coherence and returns the first problem found.
func (c *Config) Validate() error {
	switch c.Mode {
	case ModeAllowlist, ModeBlocklist:
	default:
		return fmt.Errorf("mode: must be %q or %q, got %q", ModeAllowlist, ModeBlocklist, c.Mode)
	}
	// A managed config is allowed to arrive without a proxy: the whole point of
	// config_source is that the feed supplies the routing, so a bootstrap preset
	// should be able to carry nothing but the URL to fetch it from. Requiring the
	// address here forced every installer to duplicate settings it does not own,
	// and a duplicate is a second source of truth that drifts. The datapath still
	// refuses to start without one (see superviseLoop) — it just waits instead of
	// failing the install.
	if strings.TrimSpace(c.Proxy.Address) == "" && !c.ConfigManaged() {
		return fmt.Errorf("proxy.address: required")
	}
	if c.Proxy.Port < 1 || c.Proxy.Port > 65535 {
		return fmt.Errorf("proxy.port: must be 1..65535, got %d", c.Proxy.Port)
	}
	if (c.Proxy.Username == "") != (c.Proxy.Password == "") {
		return fmt.Errorf("proxy: username and password must be set together")
	}
	for _, sn := range c.DirectSubnets {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(sn)); err != nil {
			return fmt.Errorf("direct_subnets: invalid CIDR %q: %w", sn, err)
		}
	}
	for _, sn := range c.ManagedSubnets {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(sn)); err != nil {
			return fmt.Errorf("managed_subnets: invalid CIDR %q: %w", sn, err)
		}
	}
	for _, d := range c.DirectDomains {
		if err := ValidDomainEntry(d); err != nil {
			return fmt.Errorf("direct_domains: %w", err)
		}
	}
	for _, d := range c.DNS.OpenConnectDomains {
		if NormalizeVPNSuffix(d) == "" {
			return fmt.Errorf("dns.openconnect_domains: invalid suffix %q", d)
		}
	}
	for _, d := range c.ManagedDomains {
		if err := ValidDomainEntry(d); err != nil {
			return fmt.Errorf("managed_domains: %w", err)
		}
	}
	for _, sn := range c.BypassCIDRs {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(sn)); err != nil {
			return fmt.Errorf("bypass_cidrs: invalid CIDR %q: %w (expected e.g. 198.18.0.0/15)", sn, err)
		}
	}
	fakeIP, fakeNet, err := net.ParseCIDR(c.DNS.FakeIPv4)
	if err != nil {
		return fmt.Errorf("dns.fakeip_v4: invalid CIDR %q: %w", c.DNS.FakeIPv4, err)
	}
	// Our own fake-ip range must not be bypassed: those addresses only exist
	// inside our tunnel, so excluding them from the TUN would black-hole every
	// proxied connection.
	for _, sn := range c.EffectiveBypassCIDRs() {
		_, bn, err := net.ParseCIDR(strings.TrimSpace(sn))
		if err != nil {
			continue // already reported above
		}
		if bn.Contains(fakeIP) || fakeNet.Contains(bn.IP) {
			return fmt.Errorf("dns.fakeip_v4 %q overlaps bypass_cidrs %q: the fake-ip range must stay inside the tunnel — set dns.fakeip_v4 to a range you do not bypass (recommended on a FakeIP router: %s)",
				c.DNS.FakeIPv4, sn, AltFakeIPv4)
		}
	}
	if host, _, err := net.SplitHostPort(c.Control.ClashAPI); err != nil {
		return fmt.Errorf("control.clash_api: must be host:port, got %q: %w", c.Control.ClashAPI, err)
	} else if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("control.clash_api: must listen on loopback, got %q", host)
	}
	switch c.Log.Level {
	case "", "error", "warn", "info", "debug", "trace":
	default:
		return fmt.Errorf("log.level: must be error|warn|info|debug|trace, got %q", c.Log.Level)
	}
	if err := c.validateUpdate(); err != nil {
		return err
	}
	if _, err := time.ParseDuration(c.ConfigSource.Interval); err != nil {
		return fmt.Errorf("config_source.interval: invalid duration %q: %w", c.ConfigSource.Interval, err)
	}
	if u := strings.TrimSpace(c.ConfigSource.URL); u != "" {
		pu, err := url.Parse(u)
		if err != nil || pu.Host == "" || (pu.Scheme != "http" && pu.Scheme != "https") {
			return fmt.Errorf("config_source.url: must be an http(s) URL, got %q", u)
		}
	}
	if pk := strings.TrimSpace(c.ConfigSource.PubKey); pk != "" {
		if raw, err := base64.StdEncoding.DecodeString(pk); err != nil || len(raw) != 32 {
			return fmt.Errorf("config_source.pubkey: must be a base64 32-byte Ed25519 public key")
		}
	}
	if pk := strings.TrimSpace(c.ConfigSource.PendingPubKey); pk != "" {
		if raw, err := base64.StdEncoding.DecodeString(pk); err != nil || len(raw) != 32 {
			return fmt.Errorf("config_source.pending_pubkey: must be a base64 32-byte Ed25519 public key")
		}
	}
	if m := strings.TrimSpace(c.ConfigSource.Merge); m != "" && !strings.EqualFold(m, MergeReplace) && !strings.EqualFold(m, MergeOverride) {
		return fmt.Errorf("config_source.merge: must be %q or %q, got %q", MergeReplace, MergeOverride, m)
	}
	if err := validateProxySpec("config_source.proxy", c.ConfigSource.Proxy); err != nil {
		return err
	}
	return nil
}

// validateProxySpec checks a proxy-mode string shared by update.proxy and
// config_source.proxy: "" (direct) | system | use-socks | socks5://host:port |
// http(s)://host:port.
func validateProxySpec(field, p string) error {
	p = strings.TrimSpace(p)
	if p == "" || p == "system" || p == "use-socks" {
		return nil
	}
	u, err := url.Parse(p)
	if err != nil || u.Host == "" || (u.Scheme != "socks5" && u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("%s: must be '', system, use-socks, or socks5://host:port / http://host:port, got %q", field, p)
	}
	return nil
}

func (c *Config) validateUpdate() error {
	switch c.Update.Mode {
	case UpdateOff, UpdateNotify, UpdateAuto:
	default:
		return fmt.Errorf("update.mode: must be %q, %q or %q, got %q", UpdateOff, UpdateNotify, UpdateAuto, c.Update.Mode)
	}
	if _, err := time.ParseDuration(c.Update.CheckInterval); err != nil {
		return fmt.Errorf("update.check_interval: invalid duration %q: %w", c.Update.CheckInterval, err)
	}
	if err := validateProxySpec("update.proxy", c.Update.Proxy); err != nil {
		return err
	}
	if e := strings.TrimSpace(c.Update.Endpoint); e != "" {
		u, err := url.Parse(e)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("update.endpoint: must be an http(s) URL, got %q", e)
		}
	}
	return nil
}
