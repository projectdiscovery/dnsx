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
		{"host with query", "example.com?foo=bar", "example.com"},
		{"host with fragment", "example.com#section", "example.com"},
		{"path containing embedded scheme", "example.com/redirect?url=https://other.com", "example.com"},
		{"malformed url with unescaped space in path", "https://example.com/a b", "example.com"},
		{"malformed url with invalid percent escape", "http://example.com/path%zz", "example.com"},
		{"malformed url with port and space in path", "https://example.com:8443/a b", "example.com"},
		{"malformed url with ipv6 and space in path", "https://[2001:db8::1]:8443/a b", "2001:db8::1"},
		{"malformed url with userinfo and space in path", "https://user:pass@example.com:8443/a b", "example.com"},
		{"bare email address is unchanged", "admin@example.com", "admin@example.com"},
		{"bare input ending with at sign is kept", "user@", "user@"},
		{"malformed url with empty host after userinfo", "https://user@/a b", "user@"},
		{"malformed url with space in query", "https://example.com?q=a b", "example.com"},
		{"malformed url with space in fragment", "https://example.com#a b", "example.com"},
		{"network-path reference with path", "//example.com/path", "example.com"},
		{"network-path reference with port and query", "//example.com:8443/path?x=1", "example.com"},
		{"network-path reference with ipv6", "//[2001:db8::1]:8443/path", "2001:db8::1"},
		{"network-path reference with userinfo", "//user:pass@example.com:8443/path", "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, normalizeHost(tt.input))
		})
	}
}

func TestInputHostMalformedURL(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"url with space in fragment", "https://example.com#a b", "example.com"},
		{"url with invalid percent escape", "http://example.com/path%zz", "example.com"},
		{"url with port and invalid escape", "https://example.com:8443/%zz", "example.com"},
		{"url with ipv6 and invalid escape", "https://[2001:db8::1]:8443/%zz", "2001:db8::1"},
		{"url with userinfo and invalid escape", "https://user:pass@example.com/%zz", "example.com"},
		{"url with invalid escape and query", "https://example.com/%zz?q=a", "example.com"},
		{"network-path reference", "//example.com/path", "example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.False(t, isURL(tt.input))
			require.Equal(t, tt.expected, inputHost(tt.input))
		})
	}
}

func TestInputHostInternationalized(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"host", "münchen.de", "xn--mnchen-3ya.de"},
		{"upper case host", "WWW.MÜNCHEN.de", "www.xn--mnchen-3ya.de"},
		{"host with port", "münchen.de:443", "xn--mnchen-3ya.de"},
		{"url", "https://münchen.de/a", "xn--mnchen-3ya.de"},
		{"internationalized tld", "пример.рф", "xn--e1afmkfd.xn--p1ai"},
		{"sharp s", "straße.de", "xn--strae-oqa.de"},
		{"service label", "_dmarc.münchen.de", "_dmarc.xn--mnchen-3ya.de"},
		{"trailing dot", "münchen.de.", "xn--mnchen-3ya.de."},
		{"double hyphen label", "ab--cd.münchen.de", "ab--cd.xn--mnchen-3ya.de"},
		{"cdn style label", "r3---sn-abc.münchen.de", "r3---sn-abc.xn--mnchen-3ya.de"},
		{"edge hyphen labels", "-a.b-.münchen.de", "-a.b-.xn--mnchen-3ya.de"},
		{"punycode is unchanged", "xn--mnchen-3ya.de", "xn--mnchen-3ya.de"},
		{"ascii case is unchanged", "Example.com", "Example.com"},
		{"fullwidth colon is unchanged", "münchen.de：443", "münchen.de：443"},
		{"fullwidth slash is unchanged", "münchen.de／a", "münchen.de／a"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.expected, inputHost(tt.input))
			require.Equal(t, tt.expected, inputHost(tt.expected), "second pass")
		})
	}
}
