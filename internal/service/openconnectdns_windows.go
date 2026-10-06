//go:build windows

package service

import (
	"context"
	"net"
	"runtime"
	"sort"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"socksit/internal/config"
	"socksit/internal/netmon"
	"socksit/internal/singbox"
)

// OpenConnect GUI's vpnc-script assigns the VPN resolver to a TAP adapter.
// sing-box's generic local resolver can select the public DNS server instead,
// returning the public side of a split-horizon corporate name. Read the active
// adapter's DNS suffixes and resolver directly from Windows; never write to the
// user's DNS settings.
type vpnAdapterDNS struct {
	name, description string
	up                bool
	suffixes          []string
	servers           []string
}

func readVPNAdapters() ([]vpnAdapterDNS, error) {
	size := uint32(15 * 1024)
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, 0, 0, first, &size)
		if err == windows.ERROR_BUFFER_OVERFLOW && size <= 1<<20 {
			continue
		}
		if err != nil {
			return nil, err
		}
		var out []vpnAdapterDNS
		for a := first; a != nil; a = a.Next {
			v := vpnAdapterDNS{
				name:        windows.UTF16PtrToString(a.FriendlyName),
				description: windows.UTF16PtrToString(a.Description),
				up:          a.OperStatus == windows.IfOperStatusUp,
			}
			if a.DnsSuffix != nil {
				v.suffixes = append(v.suffixes, windows.UTF16PtrToString(a.DnsSuffix))
			}
			for s := a.FirstDnsSuffix; s != nil; s = s.Next {
				v.suffixes = append(v.suffixes, windows.UTF16ToString(s.String[:]))
			}
			for s := a.FirstDnsServerAddress; s != nil; s = s.Next {
				if ip := s.Address.IP(); ip != nil {
					v.servers = append(v.servers, ip.String())
				}
			}
			out = append(out, v)
		}
		runtime.KeepAlive(buf)
		return out, nil
	}
	return nil, windows.ERROR_BUFFER_OVERFLOW
}

func openConnectAdapter(a vpnAdapterDNS) bool {
	if !a.up || strings.EqualFold(a.name, singbox.AdapterName) {
		return false
	}
	s := strings.ToLower(a.name + " " + a.description)
	return strings.Contains(s, "openconnect") || strings.Contains(s, "tap-windows adapter")
}

func vpnDNSRoutesFromAdapters(adapters []vpnAdapterDNS, manual []string) []config.VPNDNSRoute {
	var active []vpnAdapterDNS
	for _, a := range adapters {
		if openConnectAdapter(a) && len(a.servers) != 0 {
			active = append(active, a)
		}
	}
	sort.Slice(active, func(i, j int) bool { return active[i].name < active[j].name })
	seen := map[string]bool{}
	var out []config.VPNDNSRoute
	for _, a := range active {
		// A manual suffix is safe to attach automatically only when there is one
		// active OpenConnect/TAP adapter; with two, its owner is ambiguous.
		suffixes := append([]string(nil), a.suffixes...)
		if len(active) == 1 {
			suffixes = append(suffixes, manual...)
		}
		server := ""
		for _, raw := range a.servers {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip != nil && ip.To4() != nil && ip.IsGlobalUnicast() {
				server = ip.String()
				break
			}
		}
		if server == "" {
			continue
		}
		for _, raw := range suffixes {
			suffix := config.NormalizeVPNSuffix(raw)
			if suffix == "" || seen[suffix] {
				continue
			}
			seen[suffix] = true
			out = append(out, config.VPNDNSRoute{DomainSuffix: suffix, Server: server, Interface: a.name})
		}
	}
	// A VPN may advertise both a parent zone and a narrower split zone. DNS
	// rules are first-match, so the most specific suffix must come first.
	sort.Slice(out, func(i, j int) bool {
		if len(out[i].DomainSuffix) != len(out[j].DomainSuffix) {
			return len(out[i].DomainSuffix) > len(out[j].DomainSuffix)
		}
		return out[i].DomainSuffix < out[j].DomainSuffix
	})
	return out
}

func discoverOpenConnectDNS(manual []string) ([]config.VPNDNSRoute, error) {
	adapters, err := readVPNAdapters()
	if err != nil {
		return nil, err
	}
	return vpnDNSRoutesFromAdapters(adapters, manual), nil
}

func vpnDNSKey(routes []config.VPNDNSRoute) string {
	var parts []string
	for _, r := range routes {
		parts = append(parts, r.DomainSuffix+"|"+r.Server+"|"+r.Interface)
	}
	return strings.Join(parts, "\n")
}

func (r *Runtime) applyOpenConnectDNS(cfg *config.Config) {
	routes, err := discoverOpenConnectDNS(cfg.DNS.OpenConnectDomains)
	if err != nil {
		r.logf("WARN", "could not inspect OpenConnect DNS adapters: %v", err)
		return
	}
	cfg.VPNDNSRoutes = routes
	for _, route := range routes {
		cfg.ExtraDirectDomains = append(cfg.ExtraDirectDomains, route.DomainSuffix)
	}
}

// Restart only when the OpenConnect split-DNS view changes. SocksIt's own TUN
// produces network callbacks too; it is excluded from the view, preventing a
// restart loop. Polling also catches DNS-only changes without a route callback.
func (r *Runtime) superviseOpenConnectDNS(ctx context.Context) {
	changed := make(chan struct{}, 1)
	mon, err := netmon.Start(3*time.Second, func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	if err != nil {
		r.logf("WARN", "OpenConnect DNS change notifications unavailable: %v", err)
	} else {
		defer mon.Stop()
	}
	var signaled string
	for {
		t := time.NewTimer(time.Minute)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-changed:
			t.Stop()
		case <-t.C:
		}
		manual, _ := r.vpnDNSManual.Load().([]string)
		routes, err := discoverOpenConnectDNS(manual)
		if err != nil {
			continue
		}
		want := vpnDNSKey(routes)
		applied, _ := r.vpnDNSApplied.Load().(string)
		if want == applied {
			signaled = ""
			continue
		}
		if !r.enabled.Load() || !r.engineSettled() || want == signaled {
			continue
		}
		r.logf("INFO", "OpenConnect DNS changed; reloading split-DNS rules")
		r.signalRestart()
		signaled = want
	}
}
