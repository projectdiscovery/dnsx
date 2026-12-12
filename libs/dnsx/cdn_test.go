package dnsx

import (
	"net"
	"testing"

	"github.com/projectdiscovery/cdncheck"
	"github.com/stretchr/testify/require"
)

// A domain can resolve to several IPv4 addresses hosted by different
// providers; checking only the first one misses a CDN when any later
// address is served by one. 151.101.1.1 is Fastly, 192.0.2.1 is TEST-NET-1
// and matches no provider.
func TestCdnCheckConsidersEveryIPv4(t *testing.T) {
	d := &DNSX{cdn: cdncheck.New()}

	matched, name, err := d.cdnCheckIPv4s("example.com", []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("151.101.1.1")})
	require.NoError(t, err)
	require.True(t, matched, "a CDN address behind the first non-CDN address must still be detected")
	require.Equal(t, "fastly", name)

	matched, _, err = d.cdnCheckIPv4s("example.com", []net.IP{net.ParseIP("192.0.2.1"), net.ParseIP("192.0.2.2")})
	require.NoError(t, err)
	require.False(t, matched)

	_, _, err = d.cdnCheckIPv4s("example.com", nil)
	require.Error(t, err, "no IPv4 addresses must remain an error")
	require.Contains(t, err.Error(), "example.com", "the error keeps the domain, which a library caller has no other way to learn")
}
