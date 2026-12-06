package runner

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// TestNormalizeHost covers input lines that carry a port or path suffix,
// as printed by tools like naabu (host:port). The DNS lookup must run
// against the bare host.
func TestNormalizeHost(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"plain host is unchanged", "example.com", "example.com"},
		{"subdomain is unchanged", "sub.example.com", "sub.example.com"},
		{"host with port", "example.com:443", "example.com"},
		{"host with path", "example.com/login", "example.com"},
		{"host with port and path", "example.com:443/login", "example.com"},
		{"host with empty port", "example.com:", "example.com"},
		{"ipv4 with port", "1.2.3.4:53", "1.2.3.4"},
		{"plain ipv4 is unchanged", "1.2.3.4", "1.2.3.4"},
		{"bare ipv6 literal is unchanged", "2001:db8::1", "2001:db8::1"},
		{"bracketed ipv6 with port", "[2001:db8::1]:443", "2001:db8::1"},
		{"trailing slash only", "example.com/", "example.com"},
		{"rfc 2317 classless reverse name", "1.0/25.2.0.192.in-addr.arpa", "1.0/25.2.0.192.in-addr.arpa"},
		{"rfc 2317 name with trailing dot", "1.0/25.2.0.192.in-addr.arpa.", "1.0/25.2.0.192.in-addr.arpa."},
		{"rfc 2317 name with port", "1.0/25.2.0.192.in-addr.arpa:53", "1.0/25.2.0.192.in-addr.arpa"},
		{"rfc 2317 name with trailing dot and port", "1.0/25.2.0.192.in-addr.arpa.:53", "1.0/25.2.0.192.in-addr.arpa."},
		{"path ending in .arpa is still a path", "example.com/login.arpa", "example.com"},
		{"path ending in in-addr.arpa is still a path", "example.com/a/b.in-addr.arpa", "example.com"},
		{"host with port and a path ending in .arpa", "example.com:443/x.arpa", "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, normalizeHost(tt.input))
		})
	}
}
