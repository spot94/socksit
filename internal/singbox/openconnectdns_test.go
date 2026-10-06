package singbox

import (
	"testing"

	"socksit/internal/config"
)

func TestOpenConnectSplitDNSPrecedesFakeIPAndRoutesDirect(t *testing.T) {
	c := config.Default()
	c.Proxy.Address = "192.0.2.10"
	c.Apps = []string{"browser.exe"}
	c.VPNDNSRoutes = []config.VPNDNSRoute{{DomainSuffix: ".corp.example", Server: "10.8.0.53", Interface: "Ethernet 2"}}
	c.ExtraDirectDomains = []string{".corp.example"}

	sb, err := Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	if len(sb.DNS.Rules) == 0 || sb.DNS.Rules[0].Server != "dns-openconnect-0" ||
		!contains(sb.DNS.Rules[0].DomainSuffix, ".corp.example") ||
		!contains(sb.DNS.Rules[0].Domain, "corp.example") {
		t.Fatalf("OpenConnect DNS must win before local/fake-IP rules: %+v", sb.DNS.Rules)
	}
	server := sb.DNS.Servers[2]
	if server.Type != "udp" || server.Server != "10.8.0.53" || server.BindInterface != "Ethernet 2" {
		t.Fatalf("corporate resolver must use the VPN adapter: %+v", server)
	}
	direct := ruleIdx(sb.Route.Rules, func(r RouteRule) bool { return r.Outbound == tagDirect && contains(r.DomainSuffix, ".corp.example") })
	proxy := ruleIdx(sb.Route.Rules, func(r RouteRule) bool { return r.Outbound == tagProxy })
	if direct < 0 || (proxy >= 0 && direct >= proxy) {
		t.Fatalf("corporate connections must route direct before the app rule: %+v", sb.Route.Rules)
	}
	checkWithEngine(t, c)
}
