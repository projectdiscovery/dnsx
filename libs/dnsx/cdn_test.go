package dnsx

import (
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/cdncheck"
	"github.com/projectdiscovery/retryabledns/hostsfile"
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

// startCDNTestResolver answers A questions for every name from 127.0.0.1 with
// a Fastly address.
func startCDNTestResolver(t *testing.T) string {
	t.Helper()
	return startCDNTestResolverWithHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		if r.Question[0].Qtype == dns.TypeA {
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("151.101.1.1"),
			})
		}
		_ = w.WriteMsg(msg)
	}))
}

func startCDNTestResolverWithHandler(t *testing.T, handler dns.Handler) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: packetConn, Handler: handler}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})
	return packetConn.LocalAddr().String()
}

// CdnCheck must resolve through the client's own resolvers. It used to call
// net.LookupIP, so with -r the address lookup went to the system resolver, and
// a host only the configured resolver answers produced "cdn check failed for
// <host>: lookup <host> on <system resolver>" and no CDN name, while the same
// host queried with -a did report one.
func TestCdnCheckUsesConfiguredResolvers(t *testing.T) {
	d, err := New(Options{
		BaseResolvers: []string{"udp:" + startCDNTestResolver(t)},
		MaxRetries:    1,
		Timeout:       time.Second,
		OutputCDN:     true,
	})
	require.NoError(t, err)

	// .invalid is reserved and never resolves publicly, so an address for this
	// name can only come from the resolver configured above
	matched, name, err := d.CdnCheck("cdn-check.invalid")
	require.NoError(t, err)
	require.True(t, matched, "the configured resolver answers with a CDN address, so it must be detected")
	require.Equal(t, "fastly", name)

	// an address literal needs no lookup, and must keep being checked
	matched, name, err = d.CdnCheck("151.101.1.1")
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, "fastly", name)
}

// A resolver that answers A but not AAAA must still yield the IPv4 answer:
// the AAAA timeout used to discard the good A record.
func TestCdnCheckKeepsAWhenAAAAFails(t *testing.T) {
	resolver := startCDNTestResolverWithHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if r.Question[0].Qtype == dns.TypeAAAA {
			return
		}
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("151.101.1.1"),
		})
		_ = w.WriteMsg(msg)
	}))
	d, err := New(Options{
		BaseResolvers: []string{"udp:" + resolver},
		MaxRetries:    1,
		Timeout:       time.Second,
		OutputCDN:     true,
	})
	require.NoError(t, err)

	matched, name, err := d.CdnCheck("aaaa-check.invalid")
	require.NoError(t, err, "a failed AAAA query must not hide a valid A answer")
	require.True(t, matched)
	require.Equal(t, "fastly", name)
}

func TestCdnCheckLookupErrorKeepsDomain(t *testing.T) {
	t.Run("no addresses", func(t *testing.T) {
		resolver := startCDNTestResolverWithHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			msg := new(dns.Msg)
			msg.SetReply(r)
			msg.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(msg)
		}))
		d, err := New(Options{
			BaseResolvers: []string{"udp:" + resolver},
			MaxRetries:    1,
			Timeout:       time.Second,
			OutputCDN:     true,
		})
		require.NoError(t, err)

		_, _, err = d.CdnCheck("missing-check.invalid")
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing-check.invalid")
	})

	t.Run("query timeout", func(t *testing.T) {
		resolver := startCDNTestResolverWithHandler(t, dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {}))
		d, err := New(Options{
			BaseResolvers: []string{"udp:" + resolver},
			MaxRetries:    1,
			Timeout:       time.Second,
			OutputCDN:     true,
		})
		require.NoError(t, err)

		_, _, err = d.CdnCheck("timeout-check.invalid")
		require.Error(t, err)
		require.Contains(t, err.Error(), "timeout-check.invalid")
	})
}

// The CDN fallback used to call net.LookupIP, which always reads the system
// hosts file. The client's Hostsfile option defaults to false in the CLI, so
// the fallback must still take a hosts entry before asking the resolver.
func TestCdnCheckPreservesHostsFile(t *testing.T) {
	hosts, err := hostsfile.ParseDefault()
	require.NoError(t, err)
	hasIPv4 := false
	for _, ip := range hosts["localhost"] {
		if parsed := net.ParseIP(ip); parsed != nil && parsed.To4() != nil {
			hasIPv4 = true
			break
		}
	}
	if !hasIPv4 {
		t.Skip("hosts file has no IPv4 localhost entry")
	}

	d, err := New(Options{
		BaseResolvers: []string{"udp:" + startCDNTestResolver(t)},
		MaxRetries:    1,
		Timeout:       time.Second,
		OutputCDN:     true,
		Hostsfile:     false,
	})
	require.NoError(t, err)

	matched, _, err := d.CdnCheck("localhost")
	require.NoError(t, err)
	require.False(t, matched, "localhost resolves from the hosts file, not from the CDN resolver")

	matched, _, err = d.CdnCheck("LOCALHOST")
	require.NoError(t, err)
	require.False(t, matched, "hosts file lookup is case-insensitive like net.LookupIP")
}

func TestCdnCheckParsesHostsFileOnce(t *testing.T) {
	origParse := parseHostsFile
	parseCalls := 0
	parseHostsFile = func() (map[string][]string, error) {
		parseCalls++
		return map[string][]string{"Example.COM": {"151.101.1.1"}}, nil
	}
	t.Cleanup(func() { parseHostsFile = origParse })

	d, err := New(Options{
		BaseResolvers: []string{"udp:127.0.0.1:1"},
		MaxRetries:    1,
		Timeout:       time.Second,
		OutputCDN:     true,
	})
	require.NoError(t, err)

	matched, name, err := d.CdnCheck("example.com")
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, "fastly", name)

	matched, name, err = d.CdnCheck("EXAMPLE.COM")
	require.NoError(t, err)
	require.True(t, matched)
	require.Equal(t, "fastly", name)
	require.Equal(t, 1, parseCalls, "the hosts file is parsed once per client")
}
