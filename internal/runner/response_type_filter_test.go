package runner

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/dnsx/libs/dnsx"
	"github.com/projectdiscovery/retryabledns"
	"github.com/stretchr/testify/require"
)

func TestParseResponseTypeFilter(t *testing.T) {
	types, err := parseResponseTypeFilter(" A, cname ,,MX")
	require.NoError(t, err)
	require.Equal(t, []string{"a", "cname", "mx"}, types)

	for _, input := range []string{"foo", "a,foo", "any"} {
		_, err := parseResponseTypeFilter(input)
		require.Error(t, err, input)
		require.Contains(t, err.Error(), "invalid response type filter value")
	}
}

func TestShouldSkipRecordChecksEveryType(t *testing.T) {
	r := &Runner{options: &Options{responseTypeFilterMap: []string{"foo", "a"}}}
	withA := &dnsx.ResponseData{DNSData: &retryabledns.DNSData{A: []string{"192.0.2.1"}}}
	require.True(t, r.shouldSkipRecord(withA))
}

func TestHasAnyRecord(t *testing.T) {
	require.False(t, hasAnyRecord(&dnsx.ResponseData{DNSData: &retryabledns.DNSData{}}))

	cases := []struct {
		name string
		data *retryabledns.DNSData
	}{
		{"A", &retryabledns.DNSData{A: []string{"192.0.2.1"}}},
		{"AAAA", &retryabledns.DNSData{AAAA: []string{"2001:db8::1"}}},
		{"CNAME", &retryabledns.DNSData{CNAME: []string{"target.example.net"}}},
		{"MX", &retryabledns.DNSData{MX: []string{"mail.example.net"}}},
		{"NS", &retryabledns.DNSData{NS: []string{"ns1.example.net"}}},
		{"SOA", &retryabledns.DNSData{SOA: []retryabledns.SOA{{NS: "ns1.example.net", Mbox: "hostmaster.example.net"}}}},
		{"TXT", &retryabledns.DNSData{TXT: []string{"v=spf1 -all"}}},
		{"SRV", &retryabledns.DNSData{SRV: []string{"svc.example.net"}}},
		{"CAA", &retryabledns.DNSData{CAA: []string{"letsencrypt.org"}}},
		{"PTR", &retryabledns.DNSData{PTR: []string{"host.example.net"}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, hasAnyRecord(&dnsx.ResponseData{DNSData: tc.data}))
		})
	}
}

func TestNewParsesResponseTypeFilter(t *testing.T) {
	opts := &Options{ResponseTypeFilter: " A, cname ", Threads: 1, Retries: 1}
	r, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	require.Equal(t, []string{"a", "cname"}, r.options.responseTypeFilterMap)

	// Reusing *Options with a modified or cleared ResponseTypeFilter refreshes
	// responseTypeFilterMap instead of keeping stale parsed entries.
	opts.ResponseTypeFilter = "mx"
	r2, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r2.Close()) })
	require.Equal(t, []string{"mx"}, r2.options.responseTypeFilterMap)

	opts.ResponseTypeFilter = ""
	r3, err := New(opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r3.Close()) })
	require.Nil(t, r3.options.responseTypeFilterMap)

	for _, input := range []string{"foo", "a,foo", "any"} {
		r, err := New(&Options{ResponseTypeFilter: input, Threads: 1, Retries: 1})
		require.Nil(t, r, input)
		require.ErrorContains(t, err, "invalid response type filter value", input)
	}
}

// startRTFTestDNSServer serves five hosts for -a queries:
//   - live.example.com: A only
//   - dangling.example.com: CNAME + NXDOMAIN (no A)
//   - aliased.example.com: CNAME + A
//   - empty.example.com: NOERROR with no answers
//   - missing.example.com: NXDOMAIN with no answers
func startRTFTestDNSServer(t *testing.T) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true

		name := r.Question[0].Name
		q := strings.TrimSuffix(strings.ToLower(name), ".")
		if r.Question[0].Qtype != dns.TypeA {
			msg.Rcode = dns.RcodeNameError
			_ = w.WriteMsg(msg)
			return
		}

		switch q {
		case "live.example.com":
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.1"),
			})
		case "dangling.example.com":
			msg.Answer = append(msg.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: dns.Fqdn("dead.example.net"),
			})
			msg.Rcode = dns.RcodeNameError
		case "aliased.example.com":
			msg.Answer = append(msg.Answer,
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: dns.Fqdn("target.example.net"),
				},
				&dns.A{
					Hdr: dns.RR_Header{Name: dns.Fqdn("target.example.net"), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.2"),
				},
			)
		case "empty.example.com":
			// NOERROR with zero answer records
		default:
			msg.Rcode = dns.RcodeNameError
		}
		_ = w.WriteMsg(msg)
	})}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})
	return packetConn.LocalAddr().String()
}

func runRTFTest(t *testing.T, resolver string, opts Options) string {
	t.Helper()
	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	outputFile := filepath.Join(tempDir, "output.txt")
	hosts := strings.Join([]string{
		"live.example.com",
		"dangling.example.com",
		"aliased.example.com",
		"empty.example.com",
		"missing.example.com",
	}, "\n") + "\n"
	require.NoError(t, os.WriteFile(hostsFile, []byte(hosts), 0644))

	opts.Hosts = hostsFile
	opts.OutputFile = outputFile
	opts.Resolvers = resolver
	opts.Threads = 2
	opts.Retries = 1
	opts.Timeout = time.Second
	opts.Silent = true
	opts.NoColor = true

	r, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	require.NoError(t, r.Run())

	output, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	return string(output)
}

func TestRunner_rtfStructuredOutputMatchesTextMode(t *testing.T) {
	resolver := startRTFTestDNSServer(t)

	t.Run("-a -rtf a text", func(t *testing.T) {
		out := runRTFTest(t, resolver, Options{A: true, ResponseTypeFilter: "a"})
		require.Equal(t, []string{"dangling.example.com"}, splitOutputLines(out))
	})

	t.Run("-a -rtf a json", func(t *testing.T) {
		out := runRTFTest(t, resolver, Options{A: true, ResponseTypeFilter: "a", JSON: true, OmitRaw: true})
		lines := splitOutputLines(out)
		require.Len(t, lines, 1)

		var result struct {
			Host  string   `json:"host"`
			A     []string `json:"a"`
			CNAME []string `json:"cname"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &result))
		require.Equal(t, "dangling.example.com", result.Host)
		require.Empty(t, result.A)
		require.Equal(t, []string{"dead.example.net"}, result.CNAME)
	})

	t.Run("-a -rtf a raw", func(t *testing.T) {
		out := runRTFTest(t, resolver, Options{A: true, ResponseTypeFilter: "a", Raw: true})
		require.Contains(t, out, "dangling.example.com.")
		require.Contains(t, out, "dead.example.net.")
		require.NotContains(t, out, "live.example.com")
		require.NotContains(t, out, "aliased.example.com")
		require.NotContains(t, out, "empty.example.com")
		require.NotContains(t, out, "missing.example.com")
	})

	t.Run("-a -rtf a output-template", func(t *testing.T) {
		out := runRTFTest(t, resolver, Options{A: true, ResponseTypeFilter: "a", OutputTemplate: "{{host}} {{cname}}"})
		require.Equal(t, []string{"dangling.example.com dead.example.net"}, splitOutputLines(out))
	})

	t.Run("-a -rtf cname text", func(t *testing.T) {
		out := runRTFTest(t, resolver, Options{A: true, ResponseTypeFilter: "cname"})
		require.Equal(t, []string{"live.example.com"}, splitOutputLines(out))
	})

	t.Run("-a -rtf cname json", func(t *testing.T) {
		out := runRTFTest(t, resolver, Options{A: true, ResponseTypeFilter: "cname", JSON: true, OmitRaw: true})
		lines := splitOutputLines(out)
		require.Len(t, lines, 1)

		var result struct {
			Host  string   `json:"host"`
			A     []string `json:"a"`
			CNAME []string `json:"cname"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &result))
		require.Equal(t, "live.example.com", result.Host)
		require.Equal(t, []string{"192.0.2.1"}, result.A)
		require.Empty(t, result.CNAME)
	})
}
