package singbox

import (
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"

	"socksit/internal/config"
	"socksit/internal/enginedl"
)

// Engine tags used throughout the generated config.
const (
	tagFakeIP = "dns-fakeip"
	tagLocal  = "dns-local"
	tagProxy  = "proxy"
	tagDirect = "direct"
	tagTUN    = "tun-in"

	// AdapterName is the fixed Wintun adapter name (R14) — unique so SocksIt can
	// find and reconcile a stale adapter after a hard kill, and so it coexists
	// with another engine instance.
	AdapterName = "socksit"
)

// tunDNSMode is the TUN inbound's dns_mode (sing-box 1.14+).
//
// SocksIt depends on one thing here: the engine putting its own resolver (the
// address after the TUN's, 172.19.0.2) on the adapter as its DNS server. Windows
// prefers that adapter, so lookups reach the engine, which is what makes fake-ip
// work at all — "disabled" would leave the adapter without DNS and nothing would
// be proxied by name. That is "native", and it is what 1.13 did under auto_route.
//
// "hijack", the engine's default with auto_route, is "native" plus blocking port
// 53 on every other interface — on Windows only together with strict_route, which
// SocksIt keeps off. So today the two behave the same here; the mode is named
// explicitly so that neither a changed default nor a later meaning of "hijack"
// can start blocking DNS on the user's other adapters, which the OpenConnect
// split-DNS servers (bound to the VPN adapter) and the local resolver rely on.
const tunDNSMode = "native"

// beforeEngine114 reports whether the config is for an engine older than 1.14.
// Only the 1.13 line counts: it is what an install updated by replacing
// socksit.exe still has on disk until the pinned engine is fetched. Any other
// version gets the current schema, and `sing-box check` is the judge of it.
func beforeEngine114(version string) bool {
	return strings.HasPrefix(strings.TrimPrefix(strings.TrimSpace(version), "v"), "1.13.")
}

// engineFor is the engine version the config is generated for: the one the
// caller found in place, else the one this build pins.
func engineFor(c *config.Config) string {
	if v := strings.TrimSpace(c.EngineVersion); v != "" {
		return v
	}
	return enginedl.Version
}

// ForEngineBefore114 reports whether the config for c will be written for an
// engine older than 1.14.
func ForEngineBefore114(c *config.Config) bool { return beforeEngine114(engineFor(c)) }

// WrittenForEngineBefore114 reports whether a generated engine config was
// written for an engine older than 1.14. The TUN inbound tells the two apart:
// every later schema names its dns_mode. ok is false when js is not a generated
// config with a TUN inbound.
func WrittenForEngineBefore114(js []byte) (before, ok bool) {
	var c Config
	if json.Unmarshal(js, &c) != nil {
		return false, false
	}
	for _, in := range c.Inbounds {
		if in.Type == "tun" {
			return in.DNSMode == "", true
		}
	}
	return false, false
}

// Generate builds a sing-box Config from a SocksIt config, in the schema of the
// engine it is for (see engineFor): 1.14, or 1.13 for the engine of the previous
// release. The output is expected to pass `sing-box check` (asserted by the tests).
func Generate(c *config.Config) (*Config, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	// The engine of the previous release differs in two fields: it does not know
	// dns_mode (and rejects unknown fields), and it shares one DNS cache between
	// servers unless told otherwise — a name answered with a fake-ip for one
	// lookup would then be served from cache to a lookup that must get the real
	// address. From 1.14 the cache key always carries the server, so the option
	// is gone from the config instead of merely being redundant.
	legacy := beforeEngine114(engineFor(c))
	dnsMode := tunDNSMode
	if legacy {
		dnsMode = ""
	}
	apps := c.EffectiveApps() // in override-managed mode this unions user + feed apps
	regexes := appRegexes(apps)
	names := appNames(apps)
	allow := c.Mode == config.ModeAllowlist
	proxyAll := c.ProxyAllOn() // local switch: everything through the proxy, app list ignored

	out := &Config{
		Log: &Log{Level: c.LogLevel(), Timestamp: true}, // default warn: avoid per-connection INFO log bloat
		// IPv4-only datapath: the TUN has no IPv6 address (below), so v6 is not
		// carried through the tunnel and stays native — otherwise dual-stack hosts
		// (yandex, google) get RESET when the browser tries v6 through a TUN whose
		// direct outbound can't dial v6. fake-ip is v4-only to match.
		DNS: &DNS{
			Servers: []DNSServer{
				{Type: "fakeip", Tag: tagFakeIP, Inet4Range: c.DNS.FakeIPv4},
				{Type: "local", Tag: tagLocal},
			},
			IndependentCache: legacy,
		},
		Inbounds: []Inbound{{
			Type:          "tun",
			Tag:           tagTUN,
			InterfaceName: AdapterName,
			Address:       []string{"172.19.0.1/30"}, // IPv4-only: don't capture v6 (stays native)
			MTU:           9000,
			DNSMode:       dnsMode,
			AutoRoute:     true,
			StrictRoute:   false,    // full capture: lookups reach the engine through the adapter's DNS, no strict_route needed
			Stack:         "system", // KTD2: system stack (gVisor breaks Windows process matching)
			// Keep these ranges out of the tunnel entirely (more-specific routes via
			// the physical gateway). Critical for a router-side FakeIP range: such an
			// address is meaningful only to the router that minted it, so it must
			// reach the router, not our TUN. See config.DefaultBypassCIDRs.
			RouteExcludeAddress: trimAll(c.EffectiveBypassCIDRs()),
		}},
		Outbounds: []Outbound{
			proxyOutbound(c),
			{Type: "direct", Tag: tagDirect},
		},
		Route: &Route{
			AutoDetectInterface:   true,
			FindProcess:           true,                              // populate process info for every connection (Statistics)
			DefaultDomainResolver: &DomainResolver{Server: tagLocal}, // required since 1.12
			Final:                 tagDirect,
		},
		Experimental: &Experimental{ClashAPI: &ClashAPI{ExternalController: c.Control.ClashAPI}},
	}

	// Persist the fake-ip table so a restart does not strand apps that cached an
	// address from the previous run (see CacheFile). CachePath is set by the
	// service; an empty path (e.g. `socksit config gen`) simply omits it.
	if p := strings.TrimSpace(c.CachePath); p != "" {
		out.Experimental.CacheFile = &CacheFile{Enabled: true, Path: p, StoreFakeIP: true}
	}

	// Single mode: full-capture (auto_route with no route_address). The default
	// route enters the TUN, DNS is hijacked, fake-ip is assigned, and the route
	// rules below decide proxy vs direct per process. (The "polite" fake-ip-CIDR-only
	// mode was removed: it cannot intercept DNS, so it never proxied.)

	// DNS routing: the proxied set resolves through fake-ip; everyone else via
	// local. fake-ip cannot be the default/final DNS server, so final is always
	// local and blocklist selects the proxied set by inverting the app match.
	out.DNS.Final = tagLocal
	fakeAll := c.FakeIPForAll()
	// Windows' generic resolver can choose a public DNS server while OpenConnect
	// has a split-horizon answer on its own adapter. Send its advertised zones to
	// that adapter's DNS server before either local or global fake-IP rules match.
	for i, route := range c.VPNDNSRoutes {
		tag := fmt.Sprintf("dns-openconnect-%d", i)
		out.DNS.Servers = append(out.DNS.Servers, DNSServer{
			Type: "udp", Tag: tag, Server: route.Server,
			ServerPort: 53, BindInterface: route.Interface,
		})
		out.DNS.Rules = append(out.DNS.Rules, DNSRule{
			Domain:       []string{strings.TrimPrefix(route.DomainSuffix, ".")},
			DomainSuffix: []string{route.DomainSuffix},
			Action:       "route", Server: tag,
		})
	}

	// 1. Names that must resolve for real: mDNS/intranet suffixes (their true
	// address decides routing, so a fake-ip would send LAN traffic the wrong way)
	// and the proxy's own hostname (never dial the proxy through a fake address).
	directExact, directSuffix := splitDomainMatch(c.EffectiveDirectDomains())
	if len(directExact)+len(directSuffix) > 0 {
		out.DNS.Rules = append(out.DNS.Rules, DNSRule{Domain: directExact, DomainSuffix: directSuffix, Action: "route", Server: tagLocal})
	}
	if addr := strings.TrimSpace(c.Proxy.Address); addr != "" && net.ParseIP(addr) == nil {
		out.DNS.Rules = append(out.DNS.Rules, DNSRule{Domain: []string{addr}, Action: "route", Server: tagLocal})
	}

	// 2. The datapath carries no IPv6, so an AAAA answer lets traffic leave outside
	// the tunnel: unproxied, uncovered by the kill-switch and invisible in
	// Statistics. Refuse it. Per-process refusal only works when the query can be
	// attributed to the app, which on Windows it cannot (the DNS Client service
	// sends it) — so with global fake-ip the refusal is global too.
	switch {
	case proxyAll || fakeAll:
		out.DNS.Rules = append(out.DNS.Rules, DNSRule{QueryType: []string{"AAAA"}, Action: "reject"})
	default:
		for _, r := range aaaaDenyRules(allow, names, regexes) {
			out.DNS.Rules = append(out.DNS.Rules, r)
		}
	}

	// 3. Hand out fake-ip. Globally by default: the query cannot be attributed to
	// the requesting application on Windows, so a per-process rule silently never
	// matched and every proxied app resolved through the local resolver. A fake-ip
	// keeps the NAME in the connection, so the proxy resolves it at its own egress;
	// traffic that routing sends direct is re-resolved locally by the direct
	// outbound, so non-proxied apps behave as before.
	if fakeAll {
		out.DNS.Rules = append(out.DNS.Rules, DNSRule{QueryType: []string{"A"}, Action: "route", Server: tagFakeIP})
	} else if proxyAll {
		// No per-app DNS routing: the app list is ignored in this mode.
	} else if allow {
		if len(names) > 0 {
			out.DNS.Rules = append(out.DNS.Rules, DNSRule{ProcessName: names, Action: "route", Server: tagFakeIP})
		}
		if len(regexes) > 0 {
			out.DNS.Rules = append(out.DNS.Rules, DNSRule{ProcessPathRegex: regexes, Action: "route", Server: tagFakeIP})
		}
	} else if len(regexes) > 0 {
		// blocklist: everything EXCEPT the listed set resolves via fake-ip.
		out.DNS.Rules = append(out.DNS.Rules, DNSRule{ProcessPathRegex: regexes, Invert: true, Action: "route", Server: tagFakeIP})
	}

	// Route rules: sniff + DNS hijack, anti-loop to the proxy, private direct,
	// then the per-process rule.
	rules := []RouteRule{
		{Action: "sniff"},
		{Protocol: "dns", Action: "hijack-dns"},
		antiLoopRule(c.Proxy.Address),
		{IPIsPrivate: true, Action: "route", Outbound: tagDirect},
	}
	// Names that must never be proxied. Exempting them from fake-ip (above) is not
	// enough on its own: routing is per process, so a proxied app would still send
	// the (now real) address to the proxy. The domain is recovered from the
	// connection by the sniff rule above — TLS SNI or the HTTP Host header — which
	// covers what these exemptions are for; a protocol that cannot be sniffed
	// still falls back to the app rule, and to DirectSubnets for its address.
	if len(directExact)+len(directSuffix) > 0 {
		rules = append(rules, RouteRule{Domain: directExact, DomainSuffix: directSuffix, Action: "route", Outbound: tagDirect})
	}
	// Bypass ranges are already excluded from the TUN above; this is the safety
	// net for anything that still reaches the router (e.g. a socket bound before
	// the exclusions applied) — send it direct, never to the proxy.
	if bypass := trimAll(c.EffectiveBypassCIDRs()); len(bypass) > 0 {
		rules = append(rules, RouteRule{IPCIDR: bypass, Action: "route", Outbound: tagDirect})
	}
	// User-chosen bypass subnets always go direct (before the per-app rule).
	if subnets := trimAll(c.EffectiveSubnets()); len(subnets) > 0 {
		rules = append(rules, RouteRule{IPCIDR: subnets, Action: "route", Outbound: tagDirect})
	}
	if proxyAll {
		// Route everything left after the direct/bypass rules above to the proxy and
		// skip the per-app rules entirely — that is what "proxy all traffic" means.
		out.Route.Final = tagProxy
		out.Route.Rules = rules
		return out, nil
	}
	appOutbound := tagProxy
	if !allow {
		// blocklist: listed apps go direct, everything else is proxied.
		appOutbound = tagDirect
		out.Route.Final = tagProxy
	}
	// Match the listed apps by name AND by path. process_name is path-independent,
	// so it still catches processes whose full path sing-box cannot read (e.g.
	// sandboxed Electron child processes) — process_path_regex alone misses those
	// and they leak to the route's default outbound.
	if len(names) > 0 {
		rules = append(rules, RouteRule{ProcessName: names, Action: "route", Outbound: appOutbound})
	}
	if len(regexes) > 0 {
		rules = append(rules, RouteRule{ProcessPathRegex: regexes, Action: "route", Outbound: appOutbound})
	}
	out.Route.Rules = rules

	return out, nil
}

// aaaaDenyRules builds the DNS rules that deny AAAA to the proxied process set:
// the listed apps in allowlist mode, everything except them in blocklist mode.
func aaaaDenyRules(allow bool, names, regexes []string) []DNSRule {
	const reject = "reject"
	aaaa := []string{"AAAA"}
	var out []DNSRule
	if allow {
		if len(names) > 0 {
			out = append(out, DNSRule{ProcessName: names, QueryType: aaaa, Action: reject})
		}
		if len(regexes) > 0 {
			out = append(out, DNSRule{ProcessPathRegex: regexes, QueryType: aaaa, Action: reject})
		}
		return out
	}
	// blocklist: the proxied set is everything EXCEPT the listed apps.
	if len(regexes) > 0 {
		out = append(out, DNSRule{ProcessPathRegex: regexes, QueryType: aaaa, Invert: true, Action: reject})
	}
	return out
}

// Marshal renders a config to indented JSON bytes.
func Marshal(c *Config) ([]byte, error) {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sing-box config: %w", err)
	}
	return append(b, '\n'), nil
}

// GenerateJSON is the convenience path: SocksIt config -> JSON bytes.
func GenerateJSON(c *config.Config) ([]byte, error) {
	sb, err := Generate(c)
	if err != nil {
		return nil, err
	}
	return Marshal(sb)
}

func proxyOutbound(c *config.Config) Outbound {
	o := Outbound{
		Type:          "socks",
		Tag:           tagProxy,
		Server:        c.Proxy.Address,
		ServerPort:    c.Proxy.Port,
		Version:       "5",
		BindInterface: strings.TrimSpace(c.Proxy.Interface), // dial the proxy via this adapter (e.g. a VPN); empty = auto
	}
	if c.Proxy.Username != "" {
		o.Username = c.Proxy.Username
		o.Password = c.Proxy.Password
	}
	return o
}

// antiLoopRule keeps traffic to the proxy server itself off the TUN. If the
// address is an IP we pin a /32 or /128; otherwise we match the domain.
func antiLoopRule(addr string) RouteRule {
	if ip := net.ParseIP(addr); ip != nil {
		bits := "/32"
		if ip.To4() == nil {
			bits = "/128"
		}
		return RouteRule{IPCIDR: []string{addr + bits}, Action: "route", Outbound: tagDirect}
	}
	return RouteRule{Domain: []string{addr}, Action: "route", Outbound: tagDirect}
}

// appRegexes turns each app entry into a case-insensitive process_path_regex.
// Windows process/file names are case-insensitive, but sing-box process_name
// matching is case-sensitive; matching the path with (?i) restores expected
// behaviour. A bare name (chrome.exe) matches that executable in any directory;
// a full path matches exactly. All entries go into one array, so the rule
// OR-matches — and an invert (blocklist) correctly means "none of these".
func appRegexes(apps []string) []string {
	var out []string
	for _, a := range apps {
		a = strings.TrimSpace(a)
		if a == "" {
			continue
		}
		if strings.ContainsAny(a, `\/`) {
			out = append(out, `(?i)^`+regexp.QuoteMeta(a)+`$`) // full path, exact (any case)
		} else {
			out = append(out, `(?i)(?:^|[\\/])`+regexp.QuoteMeta(a)+`$`) // basename in any directory
		}
	}
	return out
}

// appNames returns the bare process names (entries without a path separator).
// These are matched with process_name, which is path-independent: it still
// catches a process whose full image path sing-box cannot read (e.g. a sandboxed
// Electron child process), where process_path_regex silently misses and the
// connection leaks to the route's default outbound. Windows image names are
// case-consistent, so exact-name matching is reliable in practice.
func appNames(apps []string) []string {
	var out []string
	for _, a := range apps {
		a = strings.TrimSpace(a)
		if a == "" || strings.ContainsAny(a, `\/`) {
			continue
		}
		out = append(out, a)
	}
	return out
}

// trimAll trims each entry and drops empties.
// splitDomainMatch turns direct-domain entries into sing-box match fields. An
// entry with a leading dot is a suffix (".local" — subdomains only); a bare name
// matches itself AND everything under it, which is what someone typing
// "agent-gw.kimi.com" means. The dot is added explicitly because sing-box
// domain_suffix is a literal string suffix: bare "kimi.com" would also match
// "notkimi.com".
func splitDomainMatch(entries []string) (exact, suffix []string) {
	for _, e := range trimAll(entries) {
		e = strings.ToLower(strings.TrimSuffix(e, "."))
		switch {
		case e == "":
		case strings.HasPrefix(e, "."):
			suffix = append(suffix, e)
		default:
			exact = append(exact, e)
			suffix = append(suffix, "."+e)
		}
	}
	return exact, suffix
}

func trimAll(in []string) []string {
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}
