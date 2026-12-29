package runner

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/stretchr/testify/require"
)

// startASNResolver answers one name with the given records, truncating the UDP
// reply so the client comes back over TCP where a large answer fits.
func startASNResolver(t *testing.T, answers map[uint16][]dns.RR) string {
	t.Helper()
	var (
		listener   net.Listener
		packetConn net.PacketConn
		resolver   string
		err        error
	)
	for i := 0; i < 10; i++ {
		listener, err = net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		resolver = listener.Addr().String()
		packetConn, err = net.ListenPacket("udp", resolver)
		if err == nil {
			break
		}
		_ = listener.Close()
	}
	require.NoError(t, err)

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 {
			msg.Answer = answers[r.Question[0].Qtype]
		}
		if len(msg.Answer) > 0 {
			if _, isTCP := w.RemoteAddr().(*net.TCPAddr); !isTCP {
				msg.Truncated = true
				msg.Answer = nil
			}
		}
		_ = w.WriteMsg(msg)
	})
	for _, server := range []*dns.Server{
		{Listener: listener, Handler: handler},
		{PacketConn: packetConn, Handler: handler},
	} {
		go func() {
			_ = server.ActivateAndServe()
		}()
		t.Cleanup(func() { _ = server.Shutdown() })
	}
	return resolver
}

// An answer decides how many addresses a host has, and every address is a
// request to the ASN service. The lookups stop at the bound and the run says
// what the answer listed.
func TestRunner_boundsASNLookupsPerHost(t *testing.T) {
	const addresses = 300
	var lookups int64
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&lookups, 1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"input":"93.184.216.1","as_number":"AS15133","as_name":"EDGECAST","as_country":"US","as_range":["93.184.216.0/24"]}]`))
	}))
	defer api.Close()

	t.Setenv("SERVER_URL", api.URL)
	key := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "00000000-0000-0000-0000-000000000000"
	t.Cleanup(func() { asnmap.PDCPApiKey = key })

	var a []dns.RR
	for i := 0; i < addresses; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(93, 184, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	resolver := startASNResolver(t, map[uint16][]dns.RR{dns.TypeA: a})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{A: true, ASN: true, ResponseOnly: true, Retries: 1})
	require.NotEmpty(t, lines)
	// the bound is spelled out rather than taken from the constant, so this
	// test fails on the code it was written for instead of failing to build
	require.LessOrEqual(t, atomic.LoadInt64(&lookups), int64(100), fmt.Sprintf("%d addresses cost at most %d lookups", addresses, 100))
	require.NotZero(t, atomic.LoadInt64(&lookups), "the addresses that are within the bound are looked up")
}

// The silent mode drops the notice about the bound, so the counts travel with
// the result: a reader can tell a partial enrichment from a complete one.
func TestRunner_reportsASNAddressCountsInJSON(t *testing.T) {
	const addresses = 300
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"input":"93.184.216.1","as_number":"AS15133","as_name":"EDGECAST","as_country":"US","as_range":["93.184.216.0/24"]}]`))
	}))
	defer api.Close()

	t.Setenv("SERVER_URL", api.URL)
	key := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "00000000-0000-0000-0000-000000000000"
	t.Cleanup(func() { asnmap.PDCPApiKey = key })

	var a []dns.RR
	for i := 0; i < addresses; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(93, 184, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	resolver := startASNResolver(t, map[uint16][]dns.RR{dns.TypeA: a})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"many.example.com"}, Options{A: true, ASN: true, JSON: true, Silent: true, Retries: 1})
	require.NotEmpty(t, lines)

	var entry struct {
		ASN struct {
			Total    int `json:"as-addresses-total"`
			LookedUp int `json:"as-addresses-looked-up"`
		} `json:"asn"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry), "the line is JSON: %s", lines[0])
	require.Equal(t, addresses, entry.ASN.Total, "the result carries how many addresses the answer listed")
	require.Equal(t, 100, entry.ASN.LookedUp, "the result carries how many were looked up")
}

// An ordinary host keeps the output it had: the counts appear only when the
// answer was cut, so their presence alone says the enrichment is partial.
func TestRunner_leavesASNCountsOffAnAnswerUnderTheBound(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"input":"93.184.216.1","as_number":"AS15133","as_name":"EDGECAST","as_country":"US","as_range":["93.184.216.0/24"]}]`))
	}))
	defer api.Close()

	t.Setenv("SERVER_URL", api.URL)
	key := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "00000000-0000-0000-0000-000000000000"
	t.Cleanup(func() { asnmap.PDCPApiKey = key })

	resolver := startASNResolver(t, map[uint16][]dns.RR{dns.TypeA: {
		&dns.A{Hdr: dns.RR_Header{Name: "one.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.IPv4(93, 184, 216, 1).To4()},
	}})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"one.example.com"}, Options{A: true, ASN: true, JSON: true, Silent: true, Retries: 1})
	require.NotEmpty(t, lines)

	var entry map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry))
	asn, ok := entry["asn"].(map[string]any)
	require.True(t, ok, "the result carries the ASN object: %s", lines[0])
	require.NotContains(t, asn, "as-addresses-total", "a whole answer says nothing about a bound")
	require.NotContains(t, asn, "as-addresses-looked-up")
}

// An IP input is looked up as itself, but the answer of a PTR-only lookup lists
// no address: the counts describe the answer, so they stay off, and the
// enrichment still happens from the input address.
func TestRunner_asnCountsDescribeTheAnswerNotTheInputAddress(t *testing.T) {
	var lookedUp atomic.Value
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lookedUp.Store(r.URL.Query().Get("ip"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"first_ip":"93.184.216.0","last_ip":"93.184.216.255","asn":15133,"country":"US","org":"EDGECAST"}]`))
	}))
	defer api.Close()

	t.Setenv("SERVER_URL", api.URL)
	key := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "00000000-0000-0000-0000-000000000000"
	t.Cleanup(func() { asnmap.PDCPApiKey = key })

	resolver := startASNResolver(t, map[uint16][]dns.RR{dns.TypePTR: {
		&dns.PTR{Hdr: dns.RR_Header{Name: "1.216.184.93.in-addr.arpa.", Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60}, Ptr: "host.example.com."},
	}})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"93.184.216.1"}, Options{PTR: true, ASN: true, JSON: true, Silent: true, Retries: 1})
	require.NotEmpty(t, lines)

	var entry map[string]any
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry))
	asn, ok := entry["asn"].(map[string]any)
	require.True(t, ok, "the result carries the ASN object: %s", lines[0])
	require.Equal(t, "AS15133", asn["as-number"], "the input address was looked up")
	require.NotContains(t, asn, "as-addresses-total", "a PTR-only answer lists no address")
	require.NotContains(t, asn, "as-addresses-looked-up")
}

// An IP input is looked up as itself, and that address is not one the answer
// listed: the looked-up count describes the answer, so it does not include it.
func TestRunner_asnLookedUpCountExcludesTheInputAddress(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"first_ip":"93.184.216.0","last_ip":"93.184.216.255","asn":15133,"country":"US","org":"EDGECAST"}]`))
	}))
	defer api.Close()

	t.Setenv("SERVER_URL", api.URL)
	key := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "00000000-0000-0000-0000-000000000000"
	t.Cleanup(func() { asnmap.PDCPApiKey = key })

	// the answer lists 150 addresses and none of them is the input
	var a []dns.RR
	for i := 0; i < 150; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "many.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(93, 184, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	resolver := startASNResolver(t, map[uint16][]dns.RR{dns.TypeA: a})

	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"93.184.216.200"}, Options{A: true, ASN: true, JSON: true, Silent: true, Retries: 1})
	require.NotEmpty(t, lines)

	var entry struct {
		ASN struct {
			Total    int `json:"as-addresses-total"`
			LookedUp int `json:"as-addresses-looked-up"`
		} `json:"asn"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry), "the line is JSON: %s", lines[0])
	require.Equal(t, 150, entry.ASN.Total, "the answer listed 150 addresses")
	require.Equal(t, 99, entry.ASN.LookedUp, "the cap spends one of its hundred on the input address")
}

// An answer with no address of its own is enriched from a separate lookup, so
// the counts have to describe that lookup: otherwise a cut there reports zero of
// zero and -silent leaves no sign that the enrichment was partial.
func TestRunner_reportsACutFallbackASNLookup(t *testing.T) {
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[{"first_ip":"93.184.216.0","last_ip":"93.184.216.255","asn":15133,"country":"US","org":"EDGECAST"}]`))
	}))
	defer api.Close()

	t.Setenv("SERVER_URL", api.URL)
	key := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "00000000-0000-0000-0000-000000000000"
	t.Cleanup(func() { asnmap.PDCPApiKey = key })

	var a []dns.RR
	for i := 0; i < 150; i++ {
		a = append(a, &dns.A{
			Hdr: dns.RR_Header{Name: "txt.example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(93, 184, byte(i>>8), byte(i&0xff)).To4(),
		})
	}
	txt := []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: "txt.example.com.", Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: []string{"hello"},
	}}
	resolver := startASNResolver(t, map[uint16][]dns.RR{dns.TypeA: a, dns.TypeTXT: txt})

	// -txt queries only the TXT record, so the answer carries no address and the
	// enrichment falls back to a fresh lookup
	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"txt.example.com"}, Options{TXT: true, ASN: true, JSON: true, Silent: true, Retries: 1})
	require.NotEmpty(t, lines)

	var entry struct {
		ASN struct {
			Total    int `json:"as-addresses-total"`
			LookedUp int `json:"as-addresses-looked-up"`
		} `json:"asn"`
	}
	require.NoError(t, json.Unmarshal([]byte(lines[0]), &entry), "the line is JSON: %s", lines[0])
	require.Equal(t, 150, entry.ASN.Total, "the fallback lookup listed 150 addresses")
	require.Equal(t, 100, entry.ASN.LookedUp, "the cap looked up the first hundred")
}
