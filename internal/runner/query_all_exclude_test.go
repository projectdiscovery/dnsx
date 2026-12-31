package runner

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/projectdiscovery/goflags"
	"github.com/stretchr/testify/require"
)

func TestRunner_queryAllExcludePTRForIP(t *testing.T) {
	var ptrQueries atomic.Int32
	resolver := startRcodeTestDNSServer(t, func(name string, qtype uint16, msg *dns.Msg) {
		switch {
		case qtype == dns.TypePTR && name == "10.2.0.192.in-addr.arpa":
			ptrQueries.Add(1)
			msg.Answer = append(msg.Answer, &dns.PTR{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
				Ptr: "ptr.example.com.",
			})
		case qtype == dns.TypeA && name == "example.com":
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.1"),
			})
		}
	})

	runConfigured := func(t *testing.T, hosts []string, opts Options) ([]string, string, int64) {
		t.Helper()
		opts.configureQueryOptions()
		return runWithCapturedStderr(t, resolver, hosts, opts)
	}

	for _, tc := range []struct {
		name string
		opts Options
	}{
		{
			name: "json",
			opts: Options{QueryAll: true, ExcludeType: goflags.StringSlice{"ptr", "axfr"}, JSON: true, OmitRaw: true},
		},
		{
			name: "raw",
			opts: Options{QueryAll: true, ExcludeType: goflags.StringSlice{"ptr", "axfr"}, Raw: true},
		},
		{
			name: "output-template",
			opts: Options{QueryAll: true, ExcludeType: goflags.StringSlice{"ptr", "axfr"}, OutputTemplate: "{{host}} {{ptr}}"},
		},
		{
			name: "text",
			opts: Options{QueryAll: true, ExcludeType: goflags.StringSlice{"ptr", "axfr"}},
		},
		{
			name: "json with default axfr enabled",
			opts: Options{QueryAll: true, ExcludeType: goflags.StringSlice{"ptr"}, JSON: true, OmitRaw: true},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ptrQueries.Store(0)
			lines, stderr, dropped := runConfigured(t, []string{"192.0.2.10"}, tc.opts)
			require.Zero(t, ptrQueries.Load(), "excluded PTR must not be queried for IP inputs")
			require.Empty(t, lines)
			require.Zero(t, dropped)
			require.Empty(t, stderr)
		})
	}

	t.Run("mixed ip and domain keeps domain and skips excluded ip", func(t *testing.T) {
		ptrQueries.Store(0)
		lines, stderr, dropped := runConfigured(t, []string{"192.0.2.10", "example.com"}, Options{
			QueryAll:    true,
			ExcludeType: goflags.StringSlice{"ptr", "axfr"},
			JSON:        true,
			OmitRaw:     true,
		})
		require.Zero(t, ptrQueries.Load())
		require.Len(t, lines, 1)
		var res struct {
			Host string   `json:"host"`
			A    []string `json:"a"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &res))
		require.Equal(t, "example.com", res.Host)
		require.Equal(t, []string{"192.0.2.1"}, res.A)
		require.Zero(t, dropped)
		require.Empty(t, stderr)
	})

	t.Run("query all without excluding ptr still resolves ip ptr", func(t *testing.T) {
		ptrQueries.Store(0)
		lines, stderr, dropped := runConfigured(t, []string{"192.0.2.10"}, Options{
			QueryAll:    true,
			ExcludeType: goflags.StringSlice{"axfr"},
			JSON:        true,
			OmitRaw:     true,
		})
		require.Equal(t, int32(1), ptrQueries.Load())
		require.Len(t, lines, 1)
		var res struct {
			Host string   `json:"host"`
			PTR  []string `json:"ptr"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &res))
		require.Equal(t, "192.0.2.10", res.Host)
		require.Equal(t, []string{"ptr.example.com"}, res.PTR)
		require.Zero(t, dropped)
		require.Empty(t, stderr)
	})

	t.Run("exclude ptr keeps asn enrichment for ip in json", func(t *testing.T) {
		asnServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`[{"first_ip":"192.0.2.0","last_ip":"192.0.2.255","asn":64500,"country":"US","org":"TEST-AS"}]`))
		}))
		defer asnServer.Close()

		t.Setenv("SERVER_URL", asnServer.URL+"/")
		previousKey := asnmap.PDCPApiKey
		asnmap.PDCPApiKey = "test"
		defer func() { asnmap.PDCPApiKey = previousKey }()

		for _, tc := range []struct {
			name string
			opts Options
		}{
			{
				name: "json",
				opts: Options{
					QueryAll:    true,
					ExcludeType: goflags.StringSlice{"ptr", "axfr"},
					ASN:         true,
					JSON:        true,
					OmitRaw:     true,
				},
			},
			{
				name: "json and raw",
				opts: Options{
					QueryAll:    true,
					ExcludeType: goflags.StringSlice{"ptr", "axfr"},
					ASN:         true,
					JSON:        true,
					Raw:         true,
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				ptrQueries.Store(0)
				lines, stderr, dropped := runConfigured(t, []string{"192.0.2.10"}, tc.opts)
				require.Zero(t, ptrQueries.Load())
				require.Len(t, lines, 1)
				var res struct {
					Host string   `json:"host"`
					PTR  []string `json:"ptr"`
					Raw  string   `json:"raw"`
					ASN  *struct {
						AsNumber string `json:"as-number"`
					} `json:"asn"`
				}
				require.NoError(t, json.Unmarshal([]byte(lines[0]), &res))
				require.Equal(t, "192.0.2.10", res.Host)
				require.Empty(t, res.PTR)
				require.Empty(t, res.Raw)
				require.NotNil(t, res.ASN)
				require.Equal(t, "AS64500", res.ASN.AsNumber)
				require.Zero(t, dropped)
				require.Empty(t, stderr)
			})
		}
	})

	t.Run("domain with only ptr remaining skips without dropped warning", func(t *testing.T) {
		ptrQueries.Store(0)
		lines, stderr, dropped := runConfigured(t, []string{"example.com"}, Options{
			QueryAll:    true,
			ExcludeType: goflags.StringSlice{"a", "aaaa", "cname", "ns", "txt", "srv", "mx", "soa", "caa", "axfr"},
			JSON:        true,
			OmitRaw:     true,
		})
		require.Zero(t, ptrQueries.Load())
		require.Empty(t, lines)
		require.Zero(t, dropped)
		require.Empty(t, stderr)
	})
}
