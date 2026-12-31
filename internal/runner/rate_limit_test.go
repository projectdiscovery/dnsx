package runner

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	asnmap "github.com/projectdiscovery/asnmap/libs"
	"github.com/stretchr/testify/require"
)

func TestRunner_rateLimitCountsEveryQuestionType(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	var received []time.Time
	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		received = append(received, time.Now())
		mu.Unlock()
		msg := new(dns.Msg)
		msg.SetReply(r)
		_ = w.WriteMsg(msg)
	})}
	go func() {
		_ = server.ActivateAndServe()
	}()
	t.Cleanup(func() {
		_ = server.Shutdown()
		_ = packetConn.Close()
	})

	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte("a.example.com\nb.example.com\nc.example.com\nd.example.com\n"), 0644))

	start := time.Now()
	runner, err := New(&Options{
		Hosts:      hostsFile,
		OutputFile: filepath.Join(tempDir, "output.txt"),
		Resolvers:  packetConn.LocalAddr().String(),
		A:          true,
		AAAA:       true,
		MX:         true,
		TXT:        true,
		RateLimit:  4,
		Threads:    4,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, runner.Close()) })
	require.NoError(t, runner.Run())

	mu.Lock()
	defer mu.Unlock()
	// 4 hosts with 4 record types each use 16 tokens. The limiter starts with 4 and adds 4 each second,
	// so the last ones exist only after 3 seconds, however slow the answers are.
	require.Len(t, received, 16)
	require.Greater(t, received[15].Sub(start), 2500*time.Millisecond, "the requests are faster than the rate limit")
}

func startRateLimitTestDNSServer(t *testing.T) (string, func() []time.Time) {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var mu sync.Mutex
	var received []time.Time
	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		received = append(received, time.Now())
		mu.Unlock()
		msg := new(dns.Msg)
		msg.SetReply(r)
		if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeMX {
			msg.Answer = append(msg.Answer, &dns.MX{
				Hdr:        dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeMX, Class: dns.ClassINET, Ttl: 60},
				Preference: 10,
				Mx:         "mail.example.com.",
			})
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

	return packetConn.LocalAddr().String(), func() []time.Time {
		mu.Lock()
		defer mu.Unlock()
		out := make([]time.Time, len(received))
		copy(out, received)
		return out
	}
}

func TestRunner_rateLimitCountsCDNFallback(t *testing.T) {
	resolver, getReceived := startRateLimitTestDNSServer(t)

	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte("a.example.com\nb.example.com\nc.example.com\nd.example.com\n"), 0644))

	start := time.Now()
	r, err := New(&Options{
		Hosts:      hostsFile,
		OutputFile: filepath.Join(tempDir, "output.txt"),
		Resolvers:  resolver,
		MX:         true,
		OutputCDN:  true,
		RateLimit:  4,
		Threads:    4,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	require.NoError(t, r.Run())

	received := getReceived()
	// 4 hosts each send 1 MX query plus 1 fallback A query for CDN detection (8 total).
	// The limiter starts with 4 tokens in New and adds 4 each second, so the 8th request
	// cannot arrive before the second 1-second window.
	require.Len(t, received, 8)
	require.Greater(t, received[7].Sub(start), 750*time.Millisecond, "CDN fallback requests bypassed the rate limit")
}

func TestRunner_rateLimitCountsASNFallback(t *testing.T) {
	asnServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`[]`))
	}))
	defer asnServer.Close()

	t.Setenv("SERVER_URL", asnServer.URL+"/")
	previousKey := asnmap.PDCPApiKey
	asnmap.PDCPApiKey = "test"
	t.Cleanup(func() { asnmap.PDCPApiKey = previousKey })

	resolver, getReceived := startRateLimitTestDNSServer(t)

	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte("a.example.com\nb.example.com\nc.example.com\nd.example.com\n"), 0644))

	start := time.Now()
	r, err := New(&Options{
		Hosts:      hostsFile,
		OutputFile: filepath.Join(tempDir, "output.txt"),
		Resolvers:  resolver,
		MX:         true,
		ASN:        true,
		RateLimit:  4,
		Threads:    4,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })
	require.NoError(t, r.Run())

	received := getReceived()
	// 4 hosts each send 1 MX query plus 2 fallback queries (A and AAAA) for ASN lookup (12 total).
	// The limiter starts with 4 tokens in New and adds 4 each second, so the 12th request
	// cannot arrive before the third 1-second window.
	require.Len(t, received, 12)
	require.Greater(t, received[11].Sub(start), 1500*time.Millisecond, "ASN fallback requests bypassed the rate limit")
}
