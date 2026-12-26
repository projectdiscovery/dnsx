package runner

import (
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startDualStackTestDNSServer answers A and AAAA questions for every name.
func startDualStackTestDNSServer(t *testing.T) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		name := r.Question[0].Name
		switch r.Question[0].Qtype {
		case dns.TypeA:
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.1"),
			})
		case dns.TypeAAAA:
			msg.Answer = append(msg.Answer, &dns.AAAA{
				Hdr:  dns.RR_Header{Name: name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
				AAAA: net.ParseIP("2001:db8::1"),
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
	return packetConn.LocalAddr().String()
}

func TestRunner_hostOutputPrintsEachHostOnce(t *testing.T) {
	resolver := startDualStackTestDNSServer(t)

	for _, tt := range []struct {
		name    string
		options Options
	}{
		{"several record types", Options{A: true, AAAA: true}},
		{"response type filter", Options{A: true, AAAA: true, ResponseTypeFilter: "cname"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tempDir := t.TempDir()
			hostsFile := filepath.Join(tempDir, "hosts.txt")
			outputFile := filepath.Join(tempDir, "output.txt")
			require.NoError(t, os.WriteFile(hostsFile, []byte("example.com\n"), 0644))

			options := tt.options
			options.Hosts = hostsFile
			options.OutputFile = outputFile
			options.Resolvers = resolver
			options.Threads = 1
			options.Retries = 1
			options.Timeout = time.Second
			options.Silent = true
			options.NoColor = true

			runner, err := New(&options)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, runner.Close()) })
			require.NoError(t, runner.Run())

			output, err := os.ReadFile(outputFile)
			require.NoError(t, err)
			require.Equal(t, []string{"example.com"}, splitOutputLines(string(output)))
		})
	}
}

func TestRunner_axfrOutputPrintsHostWithoutARecord(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	resolver := listener.Addr().String()
	packetConn, err := net.ListenPacket("udp", resolver)
	require.NoError(t, err)

	zone := make([]dns.RR, 0, 3)
	for _, record := range []string{
		"example.com. 60 IN SOA ns1.example.com. admin.example.com. 1 2 3 4 5",
		"www.example.com. 60 IN A 192.0.2.1",
		"example.com. 60 IN SOA ns1.example.com. admin.example.com. 1 2 3 4 5",
	} {
		rr, err := dns.NewRR(record)
		require.NoError(t, err)
		zone = append(zone, rr)
	}
	// only example.com can be transferred, and no name answers other questions
	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		if r.Question[0].Qtype == dns.TypeAXFR {
			if r.Question[0].Name == "example.com." {
				msg.Answer = zone
			} else {
				msg.Rcode = dns.RcodeRefused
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

	for _, tt := range []struct {
		name     string
		response bool
	}{
		{"host only", false},
		{"with -resp", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tempDir := t.TempDir()
			hostsFile := filepath.Join(tempDir, "hosts.txt")
			outputFile := filepath.Join(tempDir, "output.txt")
			require.NoError(t, os.WriteFile(hostsFile, []byte("example.com\nexample.org\n"), 0644))

			runner, err := New(&Options{
				AXFR:       true,
				Response:   tt.response,
				Hosts:      hostsFile,
				OutputFile: outputFile,
				Resolvers:  resolver,
				Threads:    1,
				Retries:    1,
				Timeout:    time.Second,
				Silent:     true,
				NoColor:    true,
			})
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, runner.Close()) })
			require.NoError(t, runner.Run())

			output, err := os.ReadFile(outputFile)
			require.NoError(t, err)
			require.Equal(t, []string{"example.com"}, splitOutputLines(string(output)))
		})
	}
}
