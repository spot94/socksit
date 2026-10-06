package config

import "testing"

func TestNormalizeVPNSuffix(t *testing.T) {
	cases := map[string]string{
		"Corp.Example.":       ".corp.example",
		".local":              ".local",
		"10.0.0.1":            "",
		"http://corp.example": "",
		"bad..example":        "",
		"":                    "",
	}
	for in, want := range cases {
		if got := NormalizeVPNSuffix(in); got != want {
			t.Errorf("NormalizeVPNSuffix(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestOpenConnectDomainOverrideValidation(t *testing.T) {
	valid := []byte("proxy: {address: 192.0.2.10, port: 1080}\nmode: allowlist\ndns: {openconnect_domains: [.corp.example]}\n")
	if _, err := Parse(valid); err != nil {
		t.Fatalf("valid override: %v", err)
	}
	invalid := []byte("proxy: {address: 192.0.2.10, port: 1080}\nmode: allowlist\ndns: {openconnect_domains: ['http://bad/path']}\n")
	if _, err := Parse(invalid); err == nil {
		t.Fatal("an invalid VPN DNS suffix must be rejected")
	}
}
