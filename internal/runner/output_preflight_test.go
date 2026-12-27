package runner

import (
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/projectdiscovery/hmap/store/hybrid"
	"github.com/stretchr/testify/require"
)

// An unwritable -o target (for example a mistyped directory) must fail
// before the scan, not when the output worker first tries to write.
func TestPreflightOutputRejectsUnwritableTarget(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "no-such-dir", "out.txt")
	r := &Runner{options: &Options{OutputFile: missing}}
	err := r.preflightOutput()
	require.Error(t, err, "preflight must reject an output file it cannot open")
	require.Contains(t, err.Error(), "output")
}

// A writable -o target passes the preflight.
func TestPreflightOutputAcceptsWritableTarget(t *testing.T) {
	writable := filepath.Join(t.TempDir(), "out.txt")
	r := &Runner{options: &Options{OutputFile: writable}}
	require.NoError(t, r.preflightOutput())
	require.FileExists(t, writable)
}

// With `-l example.com -o example.com` and no such file, the host is an
// inline value. Creating the output file before input preparation would
// make preProcessArgument read it as an (empty) input file, so the
// preflight must run after prepareInput.
func TestInlineHostSurvivesSameNamedOutputFile(t *testing.T) {
	t.Chdir(t.TempDir())
	hm, err := hybrid.New(hybrid.DefaultDiskOptions)
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, hm.Close()) })
	r := &Runner{
		options: &Options{Hosts: "example.com", OutputFile: "example.com", Threads: 1, Retries: 1, Timeout: time.Second},
		hm:      hm,
	}
	require.NoError(t, r.prepareInput())
	require.NoError(t, r.preflightOutput())
	var got []string
	r.hm.Scan(func(k, _ []byte) error {
		got = append(got, string(k))
		return nil
	})
	require.Contains(t, got, "example.com", "the inline host must be used, not the same-named output file")
	_ = os.Remove("example.com")
}

// Stream mode must preflight -o before starting workers, just like non-stream
// mode: an unwritable output path should fail before any DNS queries are sent.
func TestRunStreamPreflightsOutputBeforeQuerying(t *testing.T) {
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	var queries atomic.Int32
	server := &dns.Server{PacketConn: packetConn, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		queries.Add(1)
		msg := new(dns.Msg)
		msg.SetReply(r)
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("192.0.2.1"),
		})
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
	require.NoError(t, os.WriteFile(hostsFile, []byte("example.com\n"), 0o600))
	missingOutput := filepath.Join(tempDir, "no-such-dir", "out.txt")

	r, err := New(&Options{
		Hosts:      hostsFile,
		OutputFile: missingOutput,
		Resolvers:  packetConn.LocalAddr().String(),
		Stream:     true,
		A:          true,
		Threads:    1,
		Retries:    1,
		Timeout:    time.Second,
		Silent:     true,
		NoColor:    true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, r.Close()) })

	err = r.Run()
	require.ErrorContains(t, err, "open output file")
	require.Zero(t, queries.Load(), "stream mode must fail before sending DNS queries when -o is unwritable")
}
