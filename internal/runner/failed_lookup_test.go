package runner

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startRcodeTestDNSServer serves per-host, per-qtype DNS responses on a local
// UDP socket for failed-lookup regression tests.
func startRcodeTestDNSServer(t *testing.T, respond func(name string, qtype uint16, msg *dns.Msg)) string {
	t.Helper()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Authoritative = true
		if len(r.Question) > 0 {
			name := strings.TrimSuffix(strings.ToLower(r.Question[0].Name), ".")
			respond(name, r.Question[0].Qtype, msg)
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

// runWithCapturedStderr runs a Runner configured with opts against hosts and
// returns its output-file lines, captured stderr text, and droppedDomains count.
func runWithCapturedStderr(t *testing.T, resolver string, hosts []string, opts Options) ([]string, string, int64) {
	t.Helper()
	tempDir := t.TempDir()
	hostsFile := filepath.Join(tempDir, "hosts.txt")
	outputFile := filepath.Join(tempDir, "output.txt")
	require.NoError(t, os.WriteFile(hostsFile, []byte(strings.Join(hosts, "\n")+"\n"), 0o644))

	opts.Hosts = hostsFile
	opts.OutputFile = outputFile
	opts.Resolvers = resolver
	if opts.Threads == 0 {
		opts.Threads = 1
	}
	if opts.Retries == 0 {
		opts.Retries = 2
	}
	opts.Timeout = time.Second
	opts.Silent = true
	opts.NoColor = true
	if opts.RCode != "" {
		require.NoError(t, opts.configureRcodes())
	}

	r, err := New(&opts)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })

	pr, pw, err := os.Pipe()
	require.NoError(t, err)
	origStderr := os.Stderr
	os.Stderr = pw

	var stderrBuf bytes.Buffer
	copyDone := make(chan error, 1)
	go func() {
		_, copyErr := io.Copy(&stderrBuf, pr)
		copyDone <- copyErr
	}()

	runErr := r.Run()
	os.Stderr = origStderr
	require.NoError(t, pw.Close())
	require.NoError(t, <-copyDone)
	require.NoError(t, pr.Close())
	require.NoError(t, runErr)

	outBytes, err := os.ReadFile(outputFile)
	require.NoError(t, err)
	return splitOutputLines(string(outBytes)), stderrBuf.String(), r.droppedDomains.Load()
}

func TestRunner_failedLookupWarnsOnServfailAndRefused(t *testing.T) {
	resolver := startRcodeTestDNSServer(t, func(name string, qtype uint16, msg *dns.Msg) {
		switch name {
		case "servfail.example.com":
			msg.Rcode = dns.RcodeServerFailure
		case "refused.example.com":
			msg.Rcode = dns.RcodeRefused
		case "nxdomain.example.com":
			msg.Rcode = dns.RcodeNameError
		case "nodata.example.com":
			msg.Rcode = dns.RcodeSuccess
		case "ok.example.com":
			if qtype == dns.TypeA {
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.1"),
				})
			}
		case "partial.example.com":
			if qtype == dns.TypeA {
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.2"),
				})
			} else {
				msg.Rcode = dns.RcodeServerFailure
			}
		case "cname-servfail.example.com":
			msg.Answer = append(msg.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: dns.Fqdn("broken.example.net"),
			})
			msg.Rcode = dns.RcodeServerFailure
		}
	})

	t.Run("servfail text mode warns", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{A: true, Response: true})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("servfail default flags warns", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("refused text mode warns", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"refused.example.com"}, Options{A: true, Response: true})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("servfail stream mode warns", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{A: true, Response: true, Stream: true})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("nxdomain and nodata stay silent", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"nxdomain.example.com", "nodata.example.com"}, Options{A: true, Response: true})
		require.Empty(t, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("partial result with trailing servfail keeps answer without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"partial.example.com"}, Options{A: true, AAAA: true, Response: true})
		require.Equal(t, []string{"partial.example.com [A] [192.0.2.2]"}, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("mixed batch counts only servfail and refused while still emitting ok host", func(t *testing.T) {
		hosts := []string{
			"servfail.example.com",
			"ok.example.com",
			"refused.example.com",
			"nxdomain.example.com",
			"nodata.example.com",
		}
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, hosts, Options{A: true, Response: true})
		require.Equal(t, []string{"ok.example.com [A] [192.0.2.1]"}, lines)
		require.Equal(t, int64(2), dropped)
		require.Contains(t, stderr, "[WRN] 2 domains failed to resolve")
	})

	t.Run("explicit rcode servfail and refused emit hosts without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com", "refused.example.com"}, Options{A: true, RCode: "servfail,refused"})
		require.ElementsMatch(t, []string{
			"servfail.example.com [SERVFAIL]",
			"refused.example.com [REFUSED]",
		}, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("explicit rcode servfail with json emits json without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{A: true, JSON: true, OmitRaw: true, RCode: "servfail"})
		require.Len(t, lines, 1)
		var res struct {
			Host       string `json:"host"`
			StatusCode string `json:"status_code"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &res))
		require.Equal(t, "servfail.example.com", res.Host)
		require.Equal(t, "SERVFAIL", res.StatusCode)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("non-matching rcode warns on servfail but stays silent on nxdomain", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com", "nxdomain.example.com"}, Options{A: true, RCode: "noerror"})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("non-matching rcode warns when partial result ends in servfail", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"partial.example.com"}, Options{A: true, AAAA: true, RCode: "noerror"})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("non-matching rcode warns when cname chain ends in servfail", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{A: true, CNAME: true, RCode: "nxdomain"})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("cname chain ending in servfail warns when cname is unselected", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{A: true, Response: true})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("cname chain ending in servfail warns under -a -json", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{A: true, JSON: true, OmitRaw: true})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("cname chain ending in servfail keeps cname when -cname is selected", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{A: true, CNAME: true, Response: true})
		require.Equal(t, []string{"cname-servfail.example.com [CNAME] [broken.example.net]"}, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("cname chain ending in servfail still emits unfiltered -json without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{JSON: true, OmitRaw: true})
		require.Len(t, lines, 1)
		var res struct {
			Host       string   `json:"host"`
			CNAME      []string `json:"cname"`
			StatusCode string   `json:"status_code"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &res))
		require.Equal(t, "cname-servfail.example.com", res.Host)
		require.Equal(t, []string{"broken.example.net"}, res.CNAME)
		require.Equal(t, "SERVFAIL", res.StatusCode)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("cname chain ending in servfail warns under wildcard domain mode", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{WildcardDomain: "example.com", WildcardThreshold: 5})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("explicit -a -json warns when servfail is skipped", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{A: true, JSON: true, OmitRaw: true})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("unfiltered -json still emits servfail record without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{JSON: true, OmitRaw: true})
		require.Len(t, lines, 1)
		var res struct {
			Host       string `json:"host"`
			StatusCode string `json:"status_code"`
		}
		require.NoError(t, json.Unmarshal([]byte(lines[0]), &res))
		require.Equal(t, "servfail.example.com", res.Host)
		require.Equal(t, "SERVFAIL", res.StatusCode)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("unfiltered -raw still emits servfail response without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{Raw: true})
		require.Contains(t, strings.Join(lines, "\n"), "status: SERVFAIL")
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})
}

func TestRunner_failedLookupAxfr(t *testing.T) {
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

	zone := make([]dns.RR, 0, 3)
	for _, record := range []string{
		"axfr-ok.example.com. 60 IN SOA ns1.example.com. admin.example.com. 1 2 3 4 5",
		"www.axfr-ok.example.com. 60 IN A 192.0.2.1",
		"axfr-ok.example.com. 60 IN SOA ns1.example.com. admin.example.com. 1 2 3 4 5",
	} {
		rr, err := dns.NewRR(record)
		require.NoError(t, err)
		zone = append(zone, rr)
	}

	handler := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(r)
		if r.Question[0].Qtype == dns.TypeAXFR {
			if r.Question[0].Name == "axfr-ok.example.com." {
				msg.Answer = zone
			} else {
				msg.Rcode = dns.RcodeRefused
			}
		} else {
			msg.Rcode = dns.RcodeServerFailure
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

	lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"axfr-ok.example.com", "axfr-fail.example.com"}, Options{AXFR: true, Retries: 1})
	require.Equal(t, []string{"axfr-ok.example.com"}, lines)
	require.Equal(t, int64(1), dropped)
	require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
}

func TestRunner_failedLookupFilterModes(t *testing.T) {
	resolver := startRcodeTestDNSServer(t, func(name string, qtype uint16, msg *dns.Msg) {
		switch name {
		case "servfail.example.com", "localhost":
			msg.Rcode = dns.RcodeServerFailure
		case "cname-servfail.example.com":
			msg.Answer = append(msg.Answer, &dns.CNAME{
				Hdr:    dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
				Target: dns.Fqdn("broken.example.net"),
			})
			msg.Rcode = dns.RcodeServerFailure
		case "partial.example.com":
			if qtype == dns.TypeA {
				msg.Answer = append(msg.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.0.2.2"),
				})
			} else {
				msg.Rcode = dns.RcodeServerFailure
			}
		case "any-servfail.example.com":
			msg.Answer = append(msg.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: dns.Fqdn(name), Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.3"),
			})
			msg.Rcode = dns.RcodeServerFailure
		}
	})

	t.Run("cname chain ending in servfail warns when -rtf drops the cname", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"cname-servfail.example.com"}, Options{A: true, Response: true, ResponseTypeFilter: "cname"})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("partial result filtered by -rtf stays silent", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"partial.example.com"}, Options{A: true, AAAA: true, Response: true, ResponseTypeFilter: "a"})
		require.Empty(t, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("ANY with -rtf dropping the only record warns on servfail", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"any-servfail.example.com"}, Options{ANY: true, Response: true, ResponseTypeFilter: "a"})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})

	t.Run("hosts file entry is emitted despite a servfail resolver", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"localhost"}, Options{A: true, HostsFile: true})
		require.Equal(t, []string{"localhost"}, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("unfiltered -ot still emits servfail host without warning", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{OutputTemplate: "{{host}}"})
		require.Equal(t, []string{"servfail.example.com"}, lines)
		require.Equal(t, int64(0), dropped)
		require.Empty(t, stderr)
	})

	t.Run("filtered -a -ot warns on servfail", func(t *testing.T) {
		lines, stderr, dropped := runWithCapturedStderr(t, resolver, []string{"servfail.example.com"}, Options{A: true, OutputTemplate: "{{host}} {{a}}"})
		require.Empty(t, lines)
		require.Equal(t, int64(1), dropped)
		require.Contains(t, stderr, "[WRN] 1 domains failed to resolve")
	})
}

func TestRCodeWithoutName(t *testing.T) {
	resolver := startRcodeTestDNSServer(t, func(_ string, _ uint16, msg *dns.Msg) {
		msg.Rcode = 15
	})
	lines, _, _ := runWithCapturedStderr(t, resolver, []string{"example.com"}, Options{A: true, RCode: "15"})
	require.Equal(t, []string{"example.com [15]"}, lines)
}
