//go:build windows

package service

import (
	"testing"

	"socksit/internal/config"
)

func TestReadVPNAdapters(t *testing.T) {
	// Exercise the Windows API structure walk without changing any adapter.
	if _, err := readVPNAdapters(); err != nil {
		t.Fatalf("enumerate adapters: %v", err)
	}
}

func TestOpenConnectDNSRoutes(t *testing.T) {
	adapters := []vpnAdapterDNS{
		{name: "socksit", description: "Wintun", up: true, suffixes: []string{"corp.example"}, servers: []string{"172.19.0.2"}},
		{name: "Ethernet", description: "Intel Ethernet", up: true, suffixes: []string{"corp.example"}, servers: []string{"192.168.1.1"}},
		{name: "Ethernet 2", description: "TAP-Windows Adapter V9", up: true,
			suffixes: []string{"CORP.EXAMPLE.", "dept.corp.example"}, servers: []string{"10.8.0.53", "10.8.0.54"}},
		{name: "Old VPN", description: "OpenConnect", up: false, suffixes: []string{"stale.example"}, servers: []string{"10.9.0.53"}},
	}
	routes := vpnDNSRoutesFromAdapters(adapters, []string{".manual.example", "corp.example"})
	if len(routes) != 3 {
		t.Fatalf("routes = %+v, want three unique VPN suffixes", routes)
	}
	if routes[0].DomainSuffix != ".dept.corp.example" {
		t.Fatalf("the most specific split-DNS suffix must win first: %+v", routes)
	}
	want := map[string]bool{".corp.example": true, ".dept.corp.example": true, ".manual.example": true}
	for _, r := range routes {
		if !want[r.DomainSuffix] || r.Server != "10.8.0.53" || r.Interface != "Ethernet 2" {
			t.Errorf("unexpected route: %+v", r)
		}
	}
	if vpnDNSKey(routes) != vpnDNSKey(vpnDNSRoutesFromAdapters(adapters, []string{".manual.example", "corp.example"})) {
		t.Fatal("unchanged adapters must produce a stable reload key")
	}
}

func TestOpenConnectDNSNeedsActiveAdapterAndSuffix(t *testing.T) {
	for _, adapters := range [][]vpnAdapterDNS{
		{{name: "VPN", description: "TAP-Windows Adapter V9", up: false, suffixes: []string{"corp.example"}, servers: []string{"10.8.0.53"}}},
		{{name: "VPN", description: "TAP-Windows Adapter V9", up: true, servers: []string{"10.8.0.53"}}},
		{{name: "VPN", description: "TAP-Windows Adapter V9", up: true, suffixes: []string{"corp.example"}, servers: []string{"127.0.0.1"}}},
	} {
		if got := vpnDNSRoutesFromAdapters(adapters, nil); len(got) != 0 {
			t.Errorf("unexpected route without a usable active VPN resolver: %+v", got)
		}
	}
	if got := config.NormalizeVPNSuffix("http://bad/path"); got != "" {
		t.Errorf("accepted an invalid suffix: %q", got)
	}
}
